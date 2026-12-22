#!/usr/bin/env bash
set -Eeuo pipefail

# HeapCare PostgreSQL Encrypted Logical Backup, Manifest Verification, and
# Non-Destructive Restore Verification Helper (M37).
#
# Security boundaries:
# - Never hardcodes keys, passphrases, or database credentials.
# - Never passes passphrases/secrets as literal CLI arguments to child processes.
# - Uses OpenSSL AES-256-CBC + HMAC-SHA256 (Encrypt-then-MAC) with independent
#   PBKDF2-HMAC-SHA256 (600,000 iterations) keys for confidentiality and integrity.
# - Verifies SHA-256 sidecars, JSON manifest, and HMAC tag BEFORE decryption.

readonly HCENC_MAGIC="HCENC01"
readonly HCENC_ALG="AES-256-CBC-HMAC-SHA256-PBKDF2-600K"
readonly HCENC_ITER="600000"
readonly MANIFEST_SCHEMA_VERSION="1.0"

usage() {
  cat >&2 <<'USAGE'
Usage:
  backup-encrypted.sh backup <output-archive-path> [options]
  backup-encrypted.sh verify <archive-path> [options]
  backup-encrypted.sh restore-verify <archive-path> [options]

Backup options:
  --format <custom|tar>       Archive format before encryption (default: custom)
  --passphrase-file <path>    Owner-only file containing encryption passphrase
  --passphrase-env <var>      Environment variable holding encryption passphrase
  --key-id <id>               Non-secret key identifier stored in manifest/header
  --unencrypted               Explicitly opt out of encryption (not recommended)
  --pg-uri <uri>              Optional PostgreSQL connection URI (sets PGDATABASE)

Verify / restore-verify options:
  --passphrase-file <path>    Owner-only file containing decryption passphrase
  --passphrase-env <var>      Environment variable holding decryption passphrase
  --target-db <db_name>       Ephemeral target DB name for restore-verify
  --keep-db                   Retain ephemeral target DB after restore-verify
  --min-tables <count>        Assert restored DB has at least N user tables
  --verify-sql <sql>          Optional read-only SQL probe executed post-restore
  --pg-uri <uri>              Optional PostgreSQL maintenance URI
USAGE
  exit 2
}

die() {
  echo "ERROR: $1" >&2
  exit 1
}

die_usage() {
  echo "ERROR: $1" >&2
  exit 2
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die_usage "Required command not found: $1"
}

sha256_file() {
  local file_path=$1
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file_path" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file_path" | awk '{print tolower($1)}'
  else
    die_usage "A SHA-256 utility (sha256sum or shasum) is required."
  fi
}

file_mode() {
  local input_file=$1
  local mode
  if mode=$(stat -c '%a' "$input_file" 2>/dev/null); then
    printf '%s\n' "$mode"
  elif mode=$(stat -f '%Lp' "$input_file" 2>/dev/null); then
    printf '%s\n' "$mode"
  else
    return 1
  fi
}

assert_safe_input_file() {
  local input_file=$1
  local label=$2
  local mode mode_value

  [[ -n "$input_file" ]] || die "$label path must not be empty."
  if [[ "$input_file" == ".." || "$input_file" == ../* || \
        "$input_file" == */../* || "$input_file" == */.. ]]; then
    die "$label path must not contain '..' components."
  fi
  [[ ! -L "$input_file" ]] || die "$label must not be a symlink: $input_file"
  [[ -f "$input_file" && -r "$input_file" ]] || die "$label is missing or unreadable: $input_file"

  if mode=$(file_mode "$input_file"); then
    [[ "$mode" =~ ^[0-7]{3,4}$ ]] || die "Unable to inspect file permissions for $label: $input_file"
    mode_value=$((8#$mode))
    (( (mode_value & 0400) != 0 && (mode_value & 0077) == 0 && (mode_value & 0111) == 0 )) || \
      die "$label permissions are not restrictive enough (require owner-only read, no group/other/exec bits): $input_file"
  fi
}

validate_key_id() {
  local key_id=$1
  [[ "$key_id" =~ ^[A-Za-z0-9._:/-]{1,128}$ ]] || \
    die_usage "key-id must be 1-128 characters matching [A-Za-z0-9._:/-]."
}

validate_pg_identifier() {
  local ident=$1
  [[ "$ident" =~ ^[A-Za-z_][A-Za-z0-9_]{0,62}$ ]] || \
    die_usage "PostgreSQL database identifier must match ^[A-Za-z_][A-Za-z0-9_]{0,62}$."
}

# Parses a PostgreSQL connection URI safely without exposing embedded passwords
# in child process command-line arguments.
sanitize_pg_uri_to_env() {
  local raw_uri=$1
  local out_uri_var=$2
  local out_db_var=$3

  if [[ ! "$raw_uri" =~ ^(postgres(ql)?://)(.*)$ ]]; then
    die_usage "--pg-uri must start with postgresql:// or postgres://."
  fi

  local scheme=${BASH_REMATCH[1]}
  local rest=${BASH_REMATCH[3]}
  local sanitized_uri="$raw_uri"

  if [[ "$rest" == *"@"* ]]; then
    local authority=${rest%%@*}
    local host_and_path=${rest#*@}
    if [[ "$authority" == *":"* ]]; then
      local uri_user=${authority%%:*}
      local uri_pass=${authority#*:}
      export PGPASSWORD="$uri_pass"
      sanitized_uri="${scheme}${uri_user}@${host_and_path}"
    fi
  fi

  local uri_no_query=${sanitized_uri%%\?*}
  local db_name=${uri_no_query##*/}
  [[ -n "$db_name" ]] || db_name="postgres"

  printf -v "$out_uri_var" '%s' "$sanitized_uri"
  printf -v "$out_db_var" '%s' "$db_name"
}

json_escape() {
  local raw=$1
  raw=${raw//\\/\\\\}
  raw=${raw//\"/\\\"}
  raw=${raw//$'\n'/\\n}
  raw=${raw//$'\r'/\\r}
  raw=${raw//$'\t'/\\t}
  printf '%s' "$raw"
}

# Extracts a scalar string/number/boolean field from the flat manifest JSON without requiring jq.
manifest_get_field() {
  local manifest_file=$1
  local field_name=$2
  awk -v key="\"$field_name\"" '
    {
      line = $0
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
      if (index(line, key) == 1) {
        rest = substr(line, length(key) + 1)
        sub(/^[[:space:]]*:[[:space:]]*/, "", rest)
        sub(/,[[:space:]]*$/, "", rest)
        if (rest ~ /^".*"$/) {
          rest = substr(rest, 2, length(rest) - 2)
          gsub(/\\"/, "\"", rest)
          gsub(/\\\\/, "\\", rest)
        }
        print rest
        found = 1
        exit 0
      }
    }
    END { if (!found) exit 1 }
  ' "$manifest_file"
}

resolve_pass_spec() {
  local passphrase_file=$1
  local passphrase_env=$2

  if [[ -n "$passphrase_file" && -n "$passphrase_env" ]]; then
    die_usage "Specify either --passphrase-file or --passphrase-env, not both."
  fi

  if [[ -n "$passphrase_file" ]]; then
    assert_safe_input_file "$passphrase_file" "Passphrase file"
    local first_line
    IFS= read -r first_line < "$passphrase_file" || true
    [[ -n "$first_line" ]] || die "Passphrase file must not be empty."
    PASS_SPEC="file:$passphrase_file"
    return 0
  fi

  if [[ -n "$passphrase_env" ]]; then
    [[ "$passphrase_env" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || \
      die_usage "Invalid environment variable name for --passphrase-env."
    local env_val
    env_val=$(printenv "$passphrase_env" || true)
    [[ -n "$env_val" ]] || die "Environment variable '$passphrase_env' is unset or empty."
    PASS_SPEC="env:$passphrase_env"
    return 0
  fi

  return 1
}

# Derives a 32-byte binary MAC key using OpenSSL PBKDF2-HMAC-SHA256 without
# exposing passphrases on process command lines.
derive_mac_key_bin() {
  local mac_salt_hex=$1
  local pass_spec=$2
  local tmp_dir=$3
  local out_key_bin=$4
  local zero_in="$tmp_dir/zero32.bin"
  local enc_out="$tmp_dir/mac_kdf.bin"

  dd if=/dev/zero bs=32 count=1 2>/dev/null > "$zero_in"
  openssl enc -aes-256-cbc -pbkdf2 -iter "$HCENC_ITER" -md sha256 \
    -S "$mac_salt_hex" -pass "$pass_spec" -nopad \
    -in "$zero_in" -out "$enc_out"

  # With explicit -S, OpenSSL emits raw ciphertext blocks (32 bytes for 32 zero bytes).
  head -c 32 "$enc_out" > "$out_key_bin"
  chmod 600 "$out_key_bin"
  rm -f -- "$zero_in" "$enc_out"
}

# Computes RFC 2104 HMAC-SHA256 over input_file using a 32-byte binary key file.
# Writes 32 raw bytes to out_tag_bin without passing keys via argv.
compute_hmac_sha256_bin() {
  local key_bin=$1
  local input_file=$2
  local tmp_dir=$3
  local out_tag_bin=$4

  local key_bytes ipad_file opad_file inner_file
  key_bytes=$(od -An -tu1 -v "$key_bin")
  ipad_file="$tmp_dir/ipad.bin"
  opad_file="$tmp_dir/opad.bin"
  inner_file="$tmp_dir/hmac_inner.bin"

  local ipad_fmt="" opad_fmt="" byte_val count=0
  for byte_val in $key_bytes; do
    ipad_fmt+=$(printf '\\%03o' "$((byte_val ^ 0x36))")
    opad_fmt+=$(printf '\\%03o' "$((byte_val ^ 0x5c))")
    count=$((count + 1))
  done
  [[ "$count" -eq 32 ]] || die "Derived MAC key had unexpected length ($count bytes)."

  # Remaining 32 bytes of 64-byte HMAC block are 0x00 ^ 0x36 (=0x36=\066) and 0x00 ^ 0x5c (=0x5c=\134).
  local i=0
  while [[ "$i" -lt 32 ]]; do
    ipad_fmt+='\066'
    opad_fmt+='\134'
    i=$((i + 1))
  done

  # shellcheck disable=SC2059
  printf "$ipad_fmt" > "$ipad_file"
  # shellcheck disable=SC2059
  printf "$opad_fmt" > "$opad_file"

  cat -- "$ipad_file" "$input_file" | openssl dgst -sha256 -binary > "$inner_file"
  cat -- "$opad_file" "$inner_file" | openssl dgst -sha256 -binary > "$out_tag_bin"

  rm -f -- "$ipad_file" "$opad_file" "$inner_file"
}

constant_time_hex_equal() {
  local hex_a=$1
  local hex_b=$2
  [[ ${#hex_a} -eq 64 && ${#hex_b} -eq 64 ]] || return 1
  local diff=0 idx a_char b_char a_dec b_dec
  for ((idx = 0; idx < 64; idx += 2)); do
    a_char=${hex_a:idx:2}
    b_char=${hex_b:idx:2}
    a_dec=$((16#$a_char))
    b_dec=$((16#$b_char))
    diff=$((diff | (a_dec ^ b_dec)))
  done
  [[ "$diff" -eq 0 ]]
}

encrypt_archive_etm() {
  local plain_file=$1
  local out_enc_file=$2
  local pass_spec=$3
  local key_id=$4
  local tmp_dir=$5

  local enc_salt_hex mac_salt_hex
  enc_salt_hex=$(openssl rand -hex 8)
  mac_salt_hex=$(openssl rand -hex 8)

  local cipher_file="$tmp_dir/cipher.bin"
  local auth_payload="$tmp_dir/auth_payload.bin"
  local mac_key_bin="$tmp_dir/mac_key.bin"
  local tag_bin="$tmp_dir/hmac_tag.bin"

  openssl enc -aes-256-cbc -pbkdf2 -iter "$HCENC_ITER" -md sha256 \
    -S "$enc_salt_hex" -pass "$pass_spec" \
    -in "$plain_file" -out "$cipher_file"

  {
    printf '%s\n' "$HCENC_MAGIC"
    printf 'alg=%s\n' "$HCENC_ALG"
    printf 'iter=%s\n' "$HCENC_ITER"
    printf 'enc_salt=%s\n' "$enc_salt_hex"
    printf 'mac_salt=%s\n' "$mac_salt_hex"
    printf 'key_id=%s\n' "$key_id"
    printf 'END_HEADER\n'
  } > "$auth_payload"
  cat -- "$cipher_file" >> "$auth_payload"

  derive_mac_key_bin "$mac_salt_hex" "$pass_spec" "$tmp_dir" "$mac_key_bin"
  compute_hmac_sha256_bin "$mac_key_bin" "$auth_payload" "$tmp_dir" "$tag_bin"

  cat -- "$auth_payload" "$tag_bin" > "$out_enc_file"
  chmod 600 "$out_enc_file"
  rm -f -- "$cipher_file" "$auth_payload" "$mac_key_bin" "$tag_bin"
}

decrypt_archive_etm() {
  local enc_file=$1
  local out_plain_file=$2
  local pass_spec=$3
  local tmp_dir=$4

  local total_bytes
  total_bytes=$(wc -c < "$enc_file" | tr -d '[:space:]')
  [[ "$total_bytes" =~ ^[0-9]+$ && "$total_bytes" -gt 64 ]] || \
    die "Encrypted archive is truncated or malformed."

  local line magic="" alg="" iter="" enc_salt="" mac_salt="" key_id="" header_bytes=0 found_end=0
  local line_idx=0
  while IFS= read -r line; do
    line_idx=$((line_idx + 1))
    header_bytes=$((header_bytes + ${#line} + 1))
    if [[ "$line_idx" -eq 1 ]]; then
      magic=$line
      [[ "$magic" == "$HCENC_MAGIC" ]] || die "Unsupported or corrupt encrypted archive header."
      continue
    fi
    if [[ "$line" == "END_HEADER" ]]; then
      found_end=1
      break
    fi
    case "$line" in
      alg=*) alg=${line#alg=} ;;
      iter=*) iter=${line#iter=} ;;
      enc_salt=*) enc_salt=${line#enc_salt=} ;;
      mac_salt=*) mac_salt=${line#mac_salt=} ;;
      key_id=*) key_id=${line#key_id=} ;;
      *) die "Unexpected metadata field in encrypted archive header." ;;
    esac
    [[ "$line_idx" -lt 20 ]] || die "Encrypted archive header exceeded expected size."
  done < "$enc_file"

  [[ "$found_end" -eq 1 ]] || die "Encrypted archive header missing END_HEADER marker."
  [[ "$alg" == "$HCENC_ALG" ]] || die "Unsupported encryption algorithm in header: $alg"
  [[ "$iter" == "$HCENC_ITER" ]] || die "Unsupported KDF iteration count in header."
  [[ "$enc_salt" =~ ^[0-9a-fA-F]{16}$ ]] || die "Malformed enc_salt in archive header."
  [[ "$mac_salt" =~ ^[0-9a-fA-F]{16}$ ]] || die "Malformed mac_salt in archive header."

  local payload_end=$((total_bytes - 32))
  local cipher_bytes=$((payload_end - header_bytes))
  [[ "$cipher_bytes" -ge 16 ]] || die "Encrypted archive ciphertext is empty or truncated."

  local auth_payload="$tmp_dir/auth_payload.bin"
  local expected_tag_bin="$tmp_dir/expected_tag.bin"
  local actual_tag_bin="$tmp_dir/actual_tag.bin"
  local mac_key_bin="$tmp_dir/mac_key.bin"
  local cipher_file="$tmp_dir/cipher_only.bin"

  head -c "$payload_end" "$enc_file" > "$auth_payload"
  tail -c 32 "$enc_file" > "$expected_tag_bin"

  derive_mac_key_bin "$mac_salt" "$pass_spec" "$tmp_dir" "$mac_key_bin"
  compute_hmac_sha256_bin "$mac_key_bin" "$auth_payload" "$tmp_dir" "$actual_tag_bin"

  local expected_hex actual_hex
  expected_hex=$(od -An -tx1 -v "$expected_tag_bin" | tr -d '[:space:]')
  actual_hex=$(od -An -tx1 -v "$actual_tag_bin" | tr -d '[:space:]')

  rm -f -- "$auth_payload" "$expected_tag_bin" "$actual_tag_bin" "$mac_key_bin"

  if ! constant_time_hex_equal "$expected_hex" "$actual_hex"; then
    die "Authentication tag verification failed (wrong key or tampered archive)."
  fi

  tail -c "+$((header_bytes + 1))" "$enc_file" | head -c "$cipher_bytes" > "$cipher_file"
  if ! openssl enc -d -aes-256-cbc -pbkdf2 -iter "$HCENC_ITER" -md sha256 \
      -S "$enc_salt" -pass "$pass_spec" -in "$cipher_file" -out "$out_plain_file" 2>/dev/null; then
    rm -f -- "$cipher_file"
    die "Decryption failed after authentication."
  fi
  chmod 600 "$out_plain_file"
  rm -f -- "$cipher_file"
}

cmd_backup() {
  [[ $# -ge 1 ]] || usage
  local output_input=$1
  shift

  local format="custom"
  local passphrase_file=""
  local passphrase_env=""
  local key_id=""
  local unencrypted=0
  local pg_uri=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --format) format=${2:-}; shift 2 ;;
      --passphrase-file) passphrase_file=${2:-}; shift 2 ;;
      --passphrase-env) passphrase_env=${2:-}; shift 2 ;;
      --key-id) key_id=${2:-}; shift 2 ;;
      --unencrypted) unencrypted=1; shift ;;
      --pg-uri) pg_uri=${2:-}; shift 2 ;;
      *) die_usage "Unknown option for backup: $1" ;;
    esac
  done

  [[ "$format" == "custom" || "$format" == "tar" ]] || \
    die_usage "--format must be 'custom' or 'tar'."

  require_cmd pg_dump
  require_cmd pg_restore
  require_cmd date
  require_cmd awk

  if [[ "$unencrypted" -eq 1 && ( -n "$passphrase_file" || -n "$passphrase_env" ) ]]; then
    die_usage "--unencrypted cannot be combined with --passphrase-file or --passphrase-env."
  fi

  local PASS_SPEC=""
  local encrypted=true
  local encryption_alg="$HCENC_ALG"
  if [[ "$unencrypted" -eq 1 ]]; then
    encrypted=false
    encryption_alg="none"
    key_id=${key_id:-none}
  else
    require_cmd openssl
    require_cmd od
    if ! resolve_pass_spec "$passphrase_file" "$passphrase_env"; then
      die_usage "Encryption is required by default. Supply --passphrase-file, --passphrase-env, or explicit --unencrypted."
    fi
    if [[ -z "$key_id" ]]; then
      if [[ -n "$passphrase_env" ]]; then
        key_id="env:${passphrase_env}"
      else
        key_id="file-passphrase"
      fi
    fi
  fi
  validate_key_id "$key_id"

  local source_db dump_dbname=""
  if [[ -n "$pg_uri" ]]; then
    sanitize_pg_uri_to_env "$pg_uri" dump_dbname source_db
  else
    source_db=$(printenv PGDATABASE || true)
    [[ -n "$source_db" ]] || die_usage "PGDATABASE or --pg-uri must identify the source database."
    dump_dbname="$source_db"
  fi

  local output_name output_directory
  output_name=$(basename -- "$output_input")
  output_directory=$(dirname -- "$output_input")
  [[ -n "$output_name" && "$output_name" != "." && "$output_name" != "/" ]] || \
    die_usage "Output path must name a file."

  mkdir -p -- "$output_directory"
  output_directory=$(cd -- "$output_directory" && pwd)
  local output_archive="$output_directory/$output_name"
  local checksum_file="$output_archive.sha256"
  local manifest_file="$output_archive.manifest.json"

  if [[ -e "$output_archive" || -e "$checksum_file" || -e "$manifest_file" ]]; then
    die "Refusing to overwrite an existing archive or sidecar."
  fi

  umask 077
  _BACKUP_TMP_DIR=$(mktemp -d "$output_directory/.heapcare-backup.XXXXXX")
  local tmp_archive="$_BACKUP_TMP_DIR/final_archive"
  local tmp_checksum="$_BACKUP_TMP_DIR/final_sha256"
  local tmp_manifest="$_BACKUP_TMP_DIR/final_manifest"
  _BACKUP_OUTPUT_ARCHIVE="$output_archive"
  _BACKUP_CHECKSUM_FILE="$checksum_file"
  _BACKUP_MANIFEST_FILE="$manifest_file"
  _BACKUP_CREATED_ARCHIVE=0
  _BACKUP_CREATED_CHECKSUM=0
  _BACKUP_CREATED_MANIFEST=0
  _BACKUP_COMPLETED=0

  cleanup_backup() {
    if [[ -n "${_BACKUP_TMP_DIR:-}" ]]; then
      rm -rf -- "$_BACKUP_TMP_DIR"
    fi
    if [[ "${_BACKUP_COMPLETED:-0}" -ne 1 ]]; then
      if [[ "${_BACKUP_CREATED_ARCHIVE:-0}" -eq 1 && -n "${_BACKUP_OUTPUT_ARCHIVE:-}" ]]; then rm -f -- "$_BACKUP_OUTPUT_ARCHIVE"; fi
      if [[ "${_BACKUP_CREATED_CHECKSUM:-0}" -eq 1 && -n "${_BACKUP_CHECKSUM_FILE:-}" ]]; then rm -f -- "$_BACKUP_CHECKSUM_FILE"; fi
      if [[ "${_BACKUP_CREATED_MANIFEST:-0}" -eq 1 && -n "${_BACKUP_MANIFEST_FILE:-}" ]]; then rm -f -- "$_BACKUP_MANIFEST_FILE"; fi
    fi
  }
  trap cleanup_backup EXIT

  local raw_dump="$_BACKUP_TMP_DIR/raw.dump"
  local compressed_dump="$_BACKUP_TMP_DIR/compressed.dump"

  if [[ "$format" == "custom" ]]; then
    pg_dump --format=custom --compress=6 --no-owner --no-acl --dbname="$dump_dbname" --file="$raw_dump"
    [[ -s "$raw_dump" ]] || die "pg_dump produced an empty custom archive."
    pg_restore --list "$raw_dump" >/dev/null
    cp -- "$raw_dump" "$compressed_dump"
  else
    require_cmd gzip
    pg_dump --format=tar --no-owner --no-acl --dbname="$dump_dbname" --file="$raw_dump"
    [[ -s "$raw_dump" ]] || die "pg_dump produced an empty tar archive."
    pg_restore --list "$raw_dump" >/dev/null
    gzip -c "$raw_dump" > "$compressed_dump"
  fi
  chmod 600 "$compressed_dump"

  local plaintext_sha256
  plaintext_sha256=$(sha256_file "$compressed_dump")

  if [[ "$encrypted" == "true" ]]; then
    encrypt_archive_etm "$compressed_dump" "$tmp_archive" "$PASS_SPEC" "$key_id" "$_BACKUP_TMP_DIR"
  else
    mv -- "$compressed_dump" "$tmp_archive"
    chmod 600 "$tmp_archive"
  fi

  local archive_sha256 size_bytes created_at_utc dump_version
  archive_sha256=$(sha256_file "$tmp_archive")
  size_bytes=$(wc -c < "$tmp_archive" | tr -d '[:space:]')
  created_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  dump_version=$(pg_dump --version)

  printf '%s  %s\n' "$archive_sha256" "$output_name" > "$tmp_checksum"
  cat > "$tmp_manifest" <<JSON
{
  "schemaVersion": "$(json_escape "$MANIFEST_SCHEMA_VERSION")",
  "format": "$(json_escape "$format")",
  "compressed": true,
  "encrypted": $encrypted,
  "encryptionAlgorithm": "$(json_escape "$encryption_alg")",
  "keyId": "$(json_escape "$key_id")",
  "database": "$(json_escape "$source_db")",
  "createdAtUtc": "$(json_escape "$created_at_utc")",
  "sha256": "$(json_escape "$archive_sha256")",
  "plaintextSha256": "$(json_escape "$plaintext_sha256")",
  "sizeBytes": $size_bytes,
  "pgDumpVersion": "$(json_escape "$dump_version")"
}
JSON

  chmod 600 "$tmp_archive" "$tmp_checksum" "$tmp_manifest"

  ln -- "$tmp_archive" "$output_archive"
  _BACKUP_CREATED_ARCHIVE=1
  ln -- "$tmp_checksum" "$checksum_file"
  _BACKUP_CREATED_CHECKSUM=1
  ln -- "$tmp_manifest" "$manifest_file"
  _BACKUP_CREATED_MANIFEST=1

  _BACKUP_COMPLETED=1
  cleanup_backup
  trap - EXIT
  printf 'Created %s backup archive: %s\n' \
    "$( [[ "$encrypted" == "true" ]] && echo "encrypted" || echo "unencrypted" )" \
    "$output_archive"
  printf 'Manifest written: %s (keyId=%s, sha256=%s)\n' \
    "$manifest_file" "$key_id" "$archive_sha256"
}

verify_and_extract_archive() {
  local archive_input=$1
  local passphrase_file=$2
  local passphrase_env=$3
  local extract_dir=$4
  local out_plain_dump_path_var=$5
  local out_database_var=$6

  local archive_directory archive_name archive_path checksum_file manifest_file
  if [[ "$archive_input" == ".." || "$archive_input" == ../* || \
        "$archive_input" == */../* || "$archive_input" == */.. ]]; then
    die "Backup path must not contain '..' components."
  fi
  archive_directory=$(cd -- "$(dirname -- "$archive_input")" 2>/dev/null && pwd -P) || \
    die "Backup archive directory does not exist or is not accessible."
  archive_name=$(basename -- "$archive_input")
  [[ -n "$archive_name" && "$archive_name" != "." && "$archive_name" != ".." ]] || \
    die "Backup archive path must name a file."
  archive_path="$archive_directory/$archive_name"
  checksum_file="$archive_path.sha256"
  manifest_file="$archive_path.manifest.json"

  assert_safe_input_file "$archive_path" "Backup archive"
  assert_safe_input_file "$checksum_file" "Checksum sidecar"
  assert_safe_input_file "$manifest_file" "Manifest JSON"

  local checksum_line expected_checksum checksum_name
  checksum_line=$(awk 'NR == 1 { line = $0 } NR > 1 { extra = 1 } END { if (NR != 1 || extra) exit 1; print line }' "$checksum_file") || \
    die "Checksum sidecar must contain exactly one record."
  [[ "$checksum_line" =~ ^([[:xdigit:]]{64})\ \ (.+)$ ]] || \
    die "Checksum sidecar is malformed."
  expected_checksum=$(printf '%s' "${BASH_REMATCH[1]}" | tr '[:upper:]' '[:lower:]')
  checksum_name=${BASH_REMATCH[2]}
  [[ "$checksum_name" == "$archive_name" ]] || \
    die "Checksum sidecar names a different archive; refusing path confusion."

  local schema_version format compressed encrypted encryption_alg key_id database created_at manifest_sha plaintext_sha
  schema_version=$(manifest_get_field "$manifest_file" "schemaVersion") || die "Manifest missing schemaVersion."
  format=$(manifest_get_field "$manifest_file" "format") || die "Manifest missing format."
  compressed=$(manifest_get_field "$manifest_file" "compressed") || die "Manifest missing compressed."
  encrypted=$(manifest_get_field "$manifest_file" "encrypted") || die "Manifest missing encrypted."
  encryption_alg=$(manifest_get_field "$manifest_file" "encryptionAlgorithm") || die "Manifest missing encryptionAlgorithm."
  key_id=$(manifest_get_field "$manifest_file" "keyId") || die "Manifest missing keyId."
  database=$(manifest_get_field "$manifest_file" "database") || die "Manifest missing database."
  created_at=$(manifest_get_field "$manifest_file" "createdAtUtc") || die "Manifest missing createdAtUtc."
  manifest_sha=$(manifest_get_field "$manifest_file" "sha256") || die "Manifest missing sha256."
  plaintext_sha=$(manifest_get_field "$manifest_file" "plaintextSha256" || true)

  [[ "$schema_version" == "$MANIFEST_SCHEMA_VERSION" ]] || die "Unsupported manifest schemaVersion: $schema_version"
  [[ "$format" == "custom" || "$format" == "tar" ]] || die "Unsupported manifest format: $format"
  [[ "$compressed" == "true" ]] || die "Manifest compressed flag must be true."
  [[ "$encrypted" == "true" || "$encrypted" == "false" ]] || die "Invalid manifest encrypted flag."
  validate_key_id "$key_id"
  [[ -n "$database" ]] || die "Manifest database must not be empty."
  [[ "$created_at" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || \
    die "Malformed manifest createdAtUtc."
  [[ "$manifest_sha" =~ ^[0-9a-f]{64}$ ]] || die "Malformed manifest sha256."
  [[ "$manifest_sha" == "$expected_checksum" ]] || \
    die "Manifest sha256 disagrees with .sha256 sidecar."

  local actual_sha
  actual_sha=$(sha256_file "$archive_path")
  [[ "$actual_sha" == "$expected_checksum" ]] || \
    die "Backup archive SHA-256 checksum validation failed."

  local extracted_archive="$extract_dir/extracted.archive"
  if [[ "$encrypted" == "true" ]]; then
    require_cmd openssl
    require_cmd od
    [[ "$encryption_alg" == "$HCENC_ALG" ]] || die "Unsupported manifest encryptionAlgorithm: $encryption_alg"
    local PASS_SPEC=""
    resolve_pass_spec "$passphrase_file" "$passphrase_env" || \
      die "Backup is encrypted (keyId=$key_id); supply --passphrase-file or --passphrase-env."
    decrypt_archive_etm "$archive_path" "$extracted_archive" "$PASS_SPEC" "$extract_dir"
  else
    [[ "$encryption_alg" == "none" ]] || die "Unencrypted manifest must declare encryptionAlgorithm=none."
    cp -- "$archive_path" "$extracted_archive"
    chmod 600 "$extracted_archive"
  fi

  if [[ -n "$plaintext_sha" && "$plaintext_sha" != "null" ]]; then
    local actual_plain_sha
    actual_plain_sha=$(sha256_file "$extracted_archive")
    [[ "$actual_plain_sha" == "$plaintext_sha" ]] || \
      die "Decrypted archive plaintextSha256 mismatch."
  fi

  local pg_restore_ready="$extract_dir/ready.pgdump"
  if [[ "$format" == "custom" ]]; then
    mv -- "$extracted_archive" "$pg_restore_ready"
  else
    require_cmd gzip
    gzip -t "$extracted_archive" || die "Gzip integrity check failed for tar archive."
    gunzip -c "$extracted_archive" > "$pg_restore_ready"
    chmod 600 "$pg_restore_ready"
    rm -f -- "$extracted_archive"
  fi

  pg_restore --list "$pg_restore_ready" >/dev/null || \
    die "pg_restore --list failed on verified archive."

  printf -v "$out_plain_dump_path_var" '%s' "$pg_restore_ready"
  printf -v "$out_database_var" '%s' "$database"
}

cmd_verify() {
  [[ $# -ge 1 ]] || usage
  local archive_input=$1
  shift

  local passphrase_file="" passphrase_env=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --passphrase-file) passphrase_file=${2:-}; shift 2 ;;
      --passphrase-env) passphrase_env=${2:-}; shift 2 ;;
      *) die_usage "Unknown option for verify: $1" ;;
    esac
  done

  require_cmd awk
  require_cmd pg_restore

  umask 077
  _VERIFY_TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/heapcare-verify.XXXXXX")
  cleanup_verify() {
    if [[ -n "${_VERIFY_TMP_DIR:-}" ]]; then
      rm -rf -- "$_VERIFY_TMP_DIR"
    fi
  }
  trap cleanup_verify EXIT

  local ready_dump="" source_db=""
  verify_and_extract_archive "$archive_input" "$passphrase_file" "$passphrase_env" "$_VERIFY_TMP_DIR" ready_dump source_db
  cleanup_verify
  trap - EXIT
  printf 'Encrypted backup verification passed for database=%s (%s)\n' "$source_db" "$archive_input"
}

cmd_restore_verify() {
  [[ $# -ge 1 ]] || usage
  local archive_input=$1
  shift

  local passphrase_file="" passphrase_env="" target_db="" keep_db=0 min_tables="" verify_sql="" pg_uri=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --passphrase-file) passphrase_file=${2:-}; shift 2 ;;
      --passphrase-env) passphrase_env=${2:-}; shift 2 ;;
      --target-db) target_db=${2:-}; shift 2 ;;
      --keep-db) keep_db=1; shift ;;
      --min-tables) min_tables=${2:-}; shift 2 ;;
      --verify-sql) verify_sql=${2:-}; shift 2 ;;
      --pg-uri) pg_uri=${2:-}; shift 2 ;;
      *) die_usage "Unknown option for restore-verify: $1" ;;
    esac
  done

  require_cmd awk
  require_cmd pg_restore
  require_cmd psql
  require_cmd createdb
  require_cmd dropdb

  if [[ -n "$min_tables" ]]; then
    [[ "$min_tables" =~ ^[0-9]+$ ]] || die_usage "--min-tables must be a non-negative integer."
  fi

  if [[ -z "$target_db" ]]; then
    local rand_suffix
    rand_suffix=$(od -An -tx1 -N4 /dev/urandom 2>/dev/null | tr -d '[:space:]' || printf '%08x' "$$")
    target_db="heapcare_verify_$(date -u +%Y%m%d%H%M%S)_${rand_suffix}"
  fi
  validate_pg_identifier "$target_db"

  umask 077
  _RV_TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/heapcare-restore-verify.XXXXXX")
  _RV_CREATED_DB=0
  _RV_KEEP_DB=$keep_db
  _RV_TARGET_DB=$target_db
  _RV_MAINT_DB="postgres"
  local sanitized_pg_uri="" _ignored_maint_db=""
  if [[ -n "$pg_uri" ]]; then
    sanitize_pg_uri_to_env "$pg_uri" sanitized_pg_uri _ignored_maint_db
    _RV_MAINT_DB="$sanitized_pg_uri"
  fi

  cleanup_restore_verify() {
    if [[ -n "${_RV_TMP_DIR:-}" ]]; then
      rm -rf -- "$_RV_TMP_DIR"
    fi
    if [[ "${_RV_CREATED_DB:-0}" -eq 1 && "${_RV_KEEP_DB:-0}" -eq 0 && -n "${_RV_TARGET_DB:-}" ]]; then
      dropdb --if-exists --maintenance-db="$_RV_MAINT_DB" "$_RV_TARGET_DB" >/dev/null 2>&1 || true
    fi
  }
  trap cleanup_restore_verify EXIT

  local ready_dump="" source_db=""
  verify_and_extract_archive "$archive_input" "$passphrase_file" "$passphrase_env" "$_RV_TMP_DIR" ready_dump source_db

  if [[ "$source_db" == "$target_db" ]]; then
    die "Refusing to restore verification into source database '$source_db'."
  fi

  local database_exists
  database_exists=$(psql -X -qAt -v ON_ERROR_STOP=1 --dbname="$_RV_MAINT_DB" \
    --command="SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = '$target_db');")
  if [[ "$database_exists" == "t" ]]; then
    die "Target verification database '$target_db' already exists; refusing to overwrite."
  fi

  createdb --maintenance-db="$_RV_MAINT_DB" "$target_db"
  _RV_CREATED_DB=1

  local restore_conn
  if [[ -n "$sanitized_pg_uri" ]]; then
    local uri_base=${sanitized_pg_uri%%\?*}
    local uri_query=""
    if [[ "$sanitized_pg_uri" == *"?"* ]]; then
      uri_query="?${sanitized_pg_uri#*\?}"
    fi
    restore_conn="${uri_base%/*}/${target_db}${uri_query}"
  else
    restore_conn="$target_db"
  fi

  pg_restore --exit-on-error --single-transaction --no-owner --no-acl \
    --dbname="$restore_conn" "$ready_dump"

  psql -X -qAt -v ON_ERROR_STOP=1 --dbname="$restore_conn" --command="SELECT 1;" >/dev/null

  local table_count
  table_count=$(psql -X -qAt -v ON_ERROR_STOP=1 --dbname="$restore_conn" \
    --command="SELECT count(*) FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog', 'information_schema') AND table_type = 'BASE TABLE';")
  if [[ -n "$min_tables" && "$table_count" -lt "$min_tables" ]]; then
    die "Restored verification database has $table_count user tables, expected at least $min_tables."
  fi

  if [[ -n "$verify_sql" ]]; then
    psql -X -qAt -v ON_ERROR_STOP=1 --dbname="$restore_conn" --command="$verify_sql" >/dev/null
  fi

  cleanup_restore_verify
  trap - EXIT

  printf 'Non-destructive restore verification passed: source=%s target=%s tables=%s cleaned_up=%s\n' \
    "$source_db" "$target_db" "$table_count" "$( [[ "$keep_db" -eq 0 ]] && echo "yes" || echo "no" )"
}

main() {
  [[ $# -ge 1 ]] || usage
  local subcommand=$1
  shift
  case "$subcommand" in
    backup) cmd_backup "$@" ;;
    verify) cmd_verify "$@" ;;
    restore-verify) cmd_restore_verify "$@" ;;
    -h|--help|help) usage ;;
    *) die_usage "Unknown subcommand: $subcommand" ;;
  esac
}

main "$@"
