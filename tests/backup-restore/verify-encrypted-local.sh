#!/usr/bin/env bash
set -Eeuo pipefail

repository_root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
backup_script="$repository_root/scripts/backup-encrypted.sh"
pitr_script="$repository_root/scripts/pitr-rehearsal.sh"

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/heapcare-enc-local.XXXXXX")
trap 'rm -rf -- "$tmp_dir"' EXIT

mock_bin="$tmp_dir/mock-bin"
mkdir -p -- "$mock_bin"
chmod 700 "$tmp_dir" "$mock_bin"

cat > "$mock_bin/pg_dump" <<'MOCK_PG_DUMP'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "${1:-}" == "--version" ]]; then
  printf 'pg_dump (PostgreSQL) 16.4\n'
  exit 0
fi
out_file=""
format="custom"
for arg in "$@"; do
  case "$arg" in
    --file=*) out_file=${arg#--file=} ;;
    --format=*) format=${arg#--format=} ;;
  esac
done
[[ -n "$out_file" ]] || exit 2
printf 'SYNTHETIC_PGDUMP_%s_%s\n' "$format" "${PGDATABASE:-unknown}" > "$out_file"
MOCK_PG_DUMP

cat > "$mock_bin/pg_restore" <<'MOCK_PG_RESTORE'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "$#" -ne 2 || "$1" != "--list" || ! -f "$2" ]]; then
  exit 97
fi
grep -q '^SYNTHETIC_PGDUMP_' "$2" || exit 97
printf 'synthetic catalog listing\n'
MOCK_PG_RESTORE

chmod 700 "$mock_bin/pg_dump" "$mock_bin/pg_restore"

pass_file="$tmp_dir/pass.key"
wrong_pass_file="$tmp_dir/wrong.key"
printf 'synthetic-local-passphrase-material-01\n' > "$pass_file"
printf 'synthetic-wrong-passphrase-material-99\n' > "$wrong_pass_file"
chmod 600 "$pass_file" "$wrong_pass_file"

run_enc() {
  PATH="$mock_bin:$PATH" PGDATABASE="compilecare_synthetic_db" bash "$backup_script" "$@"
}

# 1. Encrypted custom backup + verify (passphrase-file and passphrase-env)
custom_archive="$tmp_dir/custom-backup.dump.enc"
run_enc backup "$custom_archive" --format custom --passphrase-file "$pass_file" --key-id "kms:synthetic-key-1" >/dev/null

for sidecar in "$custom_archive" "$custom_archive.sha256" "$custom_archive.manifest.json"; do
  [[ -f "$sidecar" ]] || { echo "Missing sidecar: $sidecar" >&2; exit 1; }
  if mode=$(stat -c '%a' "$sidecar" 2>/dev/null || stat -f '%Lp' "$sidecar" 2>/dev/null); then
    [[ "$mode" == "600" ]] || { echo "Expected mode 600 for $sidecar, got $mode" >&2; exit 1; }
  fi
done

grep -q '"schemaVersion": "1.0"' "$custom_archive.manifest.json"
grep -q '"format": "custom"' "$custom_archive.manifest.json"
grep -q '"encrypted": true' "$custom_archive.manifest.json"
grep -q '"encryptionAlgorithm": "AES-256-CBC-HMAC-SHA256-PBKDF2-600K"' "$custom_archive.manifest.json"
grep -q '"keyId": "kms:synthetic-key-1"' "$custom_archive.manifest.json"
grep -q '"database": "compilecare_synthetic_db"' "$custom_archive.manifest.json"

run_enc verify "$custom_archive" --passphrase-file "$pass_file" >/dev/null
TEST_KEY_ENV="synthetic-local-passphrase-material-01" run_enc verify "$custom_archive" --passphrase-env TEST_KEY_ENV >/dev/null

# 2. Encrypted tar backup + verify
tar_archive="$tmp_dir/tar-backup.tar.gz.enc"
TEST_KEY_ENV="synthetic-local-passphrase-material-01" \
  run_enc backup "$tar_archive" --format tar --passphrase-env TEST_KEY_ENV --key-id "env:TEST_KEY_ENV" >/dev/null
grep -q '"format": "tar"' "$tar_archive.manifest.json"
run_enc verify "$tar_archive" --passphrase-file "$pass_file" >/dev/null

# 3. Overwrite guard
if run_enc backup "$custom_archive" --passphrase-file "$pass_file" >/dev/null 2>&1; then
  echo "Expected overwrite refusal on existing archive." >&2
  exit 1
fi

# 4. Wrong key fails closed at HMAC verification
if run_enc verify "$custom_archive" --passphrase-file "$wrong_pass_file" >/dev/null 2>&1; then
  echo "Expected wrong passphrase verification to fail." >&2
  exit 1
fi

# 5. Corrupt archive fails checksum verification
corrupt_archive="$tmp_dir/corrupt.dump.enc"
cp -- "$custom_archive" "$corrupt_archive"
cp -- "$custom_archive.manifest.json" "$corrupt_archive.manifest.json"
sed "s/$(basename -- "$custom_archive")/$(basename -- "$corrupt_archive")/" "$custom_archive.sha256" > "$corrupt_archive.sha256"
chmod 600 "$corrupt_archive" "$corrupt_archive.sha256" "$corrupt_archive.manifest.json"
printf 'tamper' >> "$corrupt_archive"
if run_enc verify "$corrupt_archive" --passphrase-file "$pass_file" >/dev/null 2>&1; then
  echo "Expected corrupt archive checksum validation to fail." >&2
  exit 1
fi

# 6. Tampered ciphertext with updated sha256/manifest still fails HMAC tag verification
tampered_archive="$tmp_dir/tampered-hmac.dump.enc"
cp -- "$custom_archive" "$tampered_archive"
# Flip 1 byte near end (inside HMAC or ciphertext) by truncating 1 byte + appending 1 byte.
total_bytes=$(wc -c < "$tampered_archive" | tr -d '[:space:]')
head -c $((total_bytes - 1)) "$tampered_archive" > "$tampered_archive.part"
printf '\377' >> "$tampered_archive.part"
mv -- "$tampered_archive.part" "$tampered_archive"
chmod 600 "$tampered_archive"
if command -v sha256sum >/dev/null 2>&1; then
  tampered_sha=$(sha256sum "$tampered_archive" | awk '{print $1}')
else
  tampered_sha=$(shasum -a 256 "$tampered_archive" | awk '{print $1}')
fi
printf '%s  %s\n' "$tampered_sha" "$(basename -- "$tampered_archive")" > "$tampered_archive.sha256"
sed -E "s/\"sha256\": \"[0-9a-f]{64}\"/\"sha256\": \"$tampered_sha\"/" "$custom_archive.manifest.json" > "$tampered_archive.manifest.json"
chmod 600 "$tampered_archive.sha256" "$tampered_archive.manifest.json"
if run_enc verify "$tampered_archive" --passphrase-file "$pass_file" >/dev/null 2>&1; then
  echo "Expected tampered archive HMAC verification to fail." >&2
  exit 1
fi

# 7. Permissive passphrase file & symlink rejection
permissive_pass="$tmp_dir/permissive.key"
cp -- "$pass_file" "$permissive_pass"
chmod 644 "$permissive_pass"
if run_enc verify "$custom_archive" --passphrase-file "$permissive_pass" >/dev/null 2>&1; then
  echo "Expected permissive passphrase file to be rejected." >&2
  exit 1
fi

symlink_archive="$tmp_dir/symlink.dump.enc"
ln -s -- "$custom_archive" "$symlink_archive"
cp -- "$custom_archive.manifest.json" "$symlink_archive.manifest.json"
sed "s/$(basename -- "$custom_archive")/$(basename -- "$symlink_archive")/" "$custom_archive.sha256" > "$symlink_archive.sha256"
chmod 600 "$symlink_archive.sha256" "$symlink_archive.manifest.json"
if run_enc verify "$symlink_archive" --passphrase-file "$pass_file" >/dev/null 2>&1; then
  echo "Expected symlink archive to be rejected." >&2
  exit 1
fi

# 8. Missing encryption options fail closed unless --unencrypted is specified
if run_enc backup "$tmp_dir/no-enc.dump" >/dev/null 2>&1; then
  echo "Expected missing encryption flags to fail closed." >&2
  exit 1
fi

# 9. PITR verify-config validation tests
pitr_base="$tmp_dir/pitr-base"
pitr_wal="$tmp_dir/pitr-wal"
mkdir -p "$pitr_base" "$pitr_wal"
printf '16\n' > "$pitr_base/PG_VERSION"
printf 'synthetic wal\n' > "$pitr_wal/000000010000000000000001"
snippet_out="$tmp_dir/recovery.snippet"
bash "$pitr_script" verify-config \
  --basebackup-dir "$pitr_base" \
  --wal-dir "$pitr_wal" \
  --target-time "2026-12-21T15:00:00Z" \
  --output-snippet "$snippet_out" >/dev/null
grep -q "recovery_target_time = '2026-12-21T15:00:00Z'" "$snippet_out"

if bash "$pitr_script" verify-config \
    --basebackup-dir "$pitr_base" \
    --wal-dir "$pitr_wal" \
    --target-time "not-a-timestamp" >/dev/null 2>&1; then
  echo "Expected invalid PITR target time to be rejected." >&2
  exit 1
fi

echo "Local encrypted backup & PITR config verification tests passed."
