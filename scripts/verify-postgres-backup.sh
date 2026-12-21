#!/usr/bin/env bash
set -Eeuo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: verify-postgres-backup.sh <archive-path>" >&2
  exit 2
fi

die() {
  echo "$1" >&2
  exit 1
}

command -v awk >/dev/null || {
  echo "awk is required." >&2
  exit 2
}
command -v base64 >/dev/null || {
  echo "base64 is required." >&2
  exit 2
}
command -v pg_restore >/dev/null || {
  echo "pg_restore is required." >&2
  exit 2
}
if ! command -v sha256sum >/dev/null && ! command -v shasum >/dev/null; then
  echo "A SHA-256 utility (sha256sum or shasum) is required." >&2
  exit 2
fi

sha256_file() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

base64_decode() {
  if base64 --decode </dev/null >/dev/null 2>&1; then
    base64 --decode
  else
    base64 -D
  fi
}

archive_input=$1
[[ -n "$archive_input" ]] || die "Backup archive path must not be empty."
if [[ "$archive_input" == ".." || "$archive_input" == ../* || \
      "$archive_input" == */../* || "$archive_input" == */.. ]]; then
  die "Backup path must not contain '..' components; refusing path confusion."
fi

archive_directory=$(cd -- "$(dirname -- "$archive_input")" 2>/dev/null && pwd -P) || \
  die "Backup archive directory does not exist or is not accessible."
archive_name=$(basename -- "$archive_input")
[[ -n "$archive_name" && "$archive_name" != "." && "$archive_name" != ".." ]] || \
  die "Backup archive path must name a file."
archive_path="$archive_directory/$archive_name"
checksum_file="$archive_path.sha256"
manifest_file="$archive_path.manifest"

for input_file in "$archive_path" "$checksum_file" "$manifest_file"; do
  [[ ! -L "$input_file" ]] || die "Backup input is a symlink; refusing verification: $input_file"
  [[ -f "$input_file" && -r "$input_file" ]] || die "Backup input is missing or unreadable: $input_file"
done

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

for input_file in "$archive_path" "$checksum_file" "$manifest_file"; do
  if mode=$(file_mode "$input_file"); then
    [[ "$mode" =~ ^[0-7]{3,4}$ ]] || die "Could not interpret permissions for backup input: $input_file"
    mode_value=$((8#$mode))
    # Owner read is required; group/other access and all execute bits are not.
    (( (mode_value & 0400) != 0 && (mode_value & 0077) == 0 && \
       (mode_value & 0111) == 0 )) || \
      die "Backup input permissions are not restrictive enough (need owner-only read access): $input_file"
  fi
done

checksum_line=$(awk 'NR == 1 { line = $0 } NR > 1 { extra = 1 } END {
  if (NR != 1 || extra) exit 1
  print line
}' "$checksum_file") || die "Backup checksum sidecar must contain exactly one record."

[[ "$checksum_line" =~ ^([[:xdigit:]]{64})\ \ (.+)$ ]] || \
  die "Backup checksum sidecar is malformed."
expected_checksum=$(printf '%s' "${BASH_REMATCH[1]}" | tr '[:upper:]' '[:lower:]')
checksum_name=${BASH_REMATCH[2]}
[[ "$checksum_name" == "$archive_name" ]] || \
  die "Backup checksum sidecar names a different archive; refusing path confusion."

manifest_line_count=$(awk 'END { print NR }' "$manifest_file")
[[ "$manifest_line_count" == "4" ]] || die "Backup manifest must contain exactly four records."

manifest_format=$(sed -n '1p' "$manifest_file")
source_line=$(sed -n '2p' "$manifest_file")
created_at_line=$(sed -n '3p' "$manifest_file")
dump_version_line=$(sed -n '4p' "$manifest_file")

[[ "$manifest_format" == "format=custom" ]] || die "Backup manifest format is malformed."
[[ "$source_line" =~ ^source_database_base64=([A-Za-z0-9+/]*={0,2})$ ]] || \
  die "Backup manifest source database metadata is missing or malformed."
source_database_base64=${BASH_REMATCH[1]}
[[ -n "$source_database_base64" && $(( ${#source_database_base64} % 4 )) -eq 0 ]] || \
  die "Backup manifest source database metadata is missing or malformed."
[[ "$created_at_line" =~ ^created_at_utc=[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z$ ]] || \
  die "Backup manifest timestamp is malformed."
[[ "$dump_version_line" =~ ^pg_dump_version=pg_dump\ \(PostgreSQL\)\ .+$ ]] || \
  die "Backup manifest pg_dump version is malformed."

if ! source_database=$(printf '%s' "$source_database_base64" | base64_decode 2>/dev/null); then
  die "Backup manifest source database metadata could not be decoded."
fi
[[ -n "$source_database" ]] || die "Backup manifest does not identify a source database."

actual_checksum=$(sha256_file "$archive_path")
[[ "$actual_checksum" =~ ^[[:xdigit:]]{64}$ ]] || die "SHA-256 utility returned a malformed checksum."
actual_checksum_normalized=$(printf '%s' "$actual_checksum" | tr '[:upper:]' '[:lower:]')
[[ "$actual_checksum_normalized" == "$expected_checksum" ]] || die "Backup checksum validation failed."

# This only reads the archive catalog; it does not open a database connection
# and does not create, modify or restore any database or file.
pg_restore --list "$archive_path" >/dev/null || die "pg_restore could not list the backup archive."

printf 'PostgreSQL logical backup verification passed: %s\n' "$archive_path"
