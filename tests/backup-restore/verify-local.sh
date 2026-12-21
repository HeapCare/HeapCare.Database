#!/usr/bin/env bash
set -Eeuo pipefail

repository_root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
verifier="$repository_root/scripts/verify-postgres-backup.sh"
temporary_directory=$(mktemp -d "${TMPDIR:-/tmp}/heapcare-backup-verifier.XXXXXX")
trap 'rm -rf -- "$temporary_directory"' EXIT

mock_bin="$temporary_directory/mock-bin"
mkdir -- "$mock_bin"

real_sha256sum=$(command -v sha256sum || true)
real_shasum=$(command -v shasum || true)
if [[ -z "$real_sha256sum" && -z "$real_shasum" ]]; then
  echo "A SHA-256 utility is required for the local verifier test." >&2
  exit 2
fi

cat > "$mock_bin/pg_restore" <<'MOCK_PG_RESTORE'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "${MOCK_PG_RESTORE_FAIL:-0}" == "1" || "$#" -ne 2 || "$1" != "--list" || ! -f "$2" ]]; then
  exit 97
fi
printf 'synthetic catalog listing\n'
MOCK_PG_RESTORE

cat > "$mock_bin/sha256sum" <<'MOCK_SHA256SUM'
#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "$#" -ne 1 ]]; then
  exit 98
fi
if [[ -n "${REAL_SHA256SUM:-}" ]]; then
  "$REAL_SHA256SUM" "$1"
else
  "$REAL_SHASUM" -a 256 "$1"
fi
MOCK_SHA256SUM

cat > "$mock_bin/psql" <<'MOCK_PSQL'
#!/usr/bin/env bash
echo "psql must not be invoked by backup verification" >&2
exit 99
MOCK_PSQL

chmod 700 "$mock_bin/pg_restore" "$mock_bin/sha256sum" "$mock_bin/psql"

if [[ -n "$real_sha256sum" ]]; then
  real_hash_file() {
    "$real_sha256sum" "$1" | awk '{print $1}'
  }
else
  real_hash_file() {
    "$real_shasum" -a 256 "$1" | awk '{print $1}'
  }
fi

run_verifier() {
  PATH="$mock_bin:$PATH" \
    REAL_SHA256SUM="$real_sha256sum" \
    REAL_SHASUM="$real_shasum" \
    bash "$verifier" "$1"
}

expect_pg_restore_failure() {
  local archive_path=$1
  if PATH="$mock_bin:$PATH" \
      REAL_SHA256SUM="$real_sha256sum" \
      REAL_SHASUM="$real_shasum" \
      MOCK_PG_RESTORE_FAIL=1 \
      bash "$verifier" "$archive_path" >/dev/null 2>&1; then
    echo "Verifier unexpectedly accepted a failed pg_restore listing." >&2
    exit 1
  fi
}

expect_failure() {
  local archive_path=$1
  local output_file="$archive_path.result"
  if run_verifier "$archive_path" >"$output_file" 2>&1; then
    echo "Verifier unexpectedly accepted $archive_path" >&2
    cat "$output_file" >&2
    exit 1
  fi
}

make_fixture() {
  local fixture_name=$1
  local fixture_directory="$temporary_directory/$fixture_name"
  local archive_path="$fixture_directory/synthetic.dump"
  local source_database_base64
  local archive_hash

  mkdir -- "$fixture_directory"
  printf 'synthetic logical archive for %s\n' "$fixture_name" > "$archive_path"
  archive_hash=$(real_hash_file "$archive_path")
  source_database_base64=$(printf '%s' 'compilecare_synthetic_source' | base64 | tr -d '\n')
  printf '%s  %s\n' "$archive_hash" "$(basename -- "$archive_path")" > "$archive_path.sha256"
  {
    printf 'format=custom\n'
    printf 'source_database_base64=%s\n' "$source_database_base64"
    printf 'created_at_utc=2026-12-21T00:00:00Z\n'
    printf 'pg_dump_version=pg_dump (PostgreSQL) 16.0\n'
  } > "$archive_path.manifest"
  chmod 600 "$archive_path" "$archive_path.sha256" "$archive_path.manifest"
  printf '%s\n' "$archive_path"
}

valid_archive=$(make_fixture valid)
valid_archive_before=$(real_hash_file "$valid_archive")
valid_checksum_before=$(real_hash_file "$valid_archive.sha256")
valid_manifest_before=$(real_hash_file "$valid_archive.manifest")
run_verifier "$valid_archive" >/dev/null
[[ "$valid_archive_before" == $(real_hash_file "$valid_archive") ]]
[[ "$valid_checksum_before" == $(real_hash_file "$valid_archive.sha256") ]]
[[ "$valid_manifest_before" == $(real_hash_file "$valid_archive.manifest") ]]
expect_pg_restore_failure "$valid_archive"

missing_sidecar=$(make_fixture missing-sidecar)
rm -- "$missing_sidecar.sha256"
expect_failure "$missing_sidecar"

malformed_checksum=$(make_fixture malformed-checksum)
printf 'not-a-checksum\n' > "$malformed_checksum.sha256"
chmod 600 "$malformed_checksum.sha256"
expect_failure "$malformed_checksum"

mismatched_checksum=$(make_fixture mismatched-checksum)
printf '%064d  %s\n' 0 "$(basename -- "$mismatched_checksum")" > "$mismatched_checksum.sha256"
chmod 600 "$mismatched_checksum.sha256"
expect_failure "$mismatched_checksum"

confused_path=$(make_fixture confused-path)
sed -i.bak 's/  synthetic.dump$/  other.dump/' "$confused_path.sha256"
rm -- "$confused_path.sha256.bak"
expect_failure "$confused_path"

malformed_manifest=$(make_fixture malformed-manifest)
sed -i.bak 's/^format=custom$/format=plain/' "$malformed_manifest.manifest"
rm -- "$malformed_manifest.manifest.bak"
expect_failure "$malformed_manifest"

missing_source=$(make_fixture missing-source)
sed -i.bak 's/^source_database_base64=.*/source_database_base64=/' "$missing_source.manifest"
rm -- "$missing_source.manifest.bak"
expect_failure "$missing_source"

permissive_input=$(make_fixture permissive-input)
chmod 644 "$permissive_input"
expect_failure "$permissive_input"

symlink_real_archive=$(make_fixture symlink-real)
symlink_archive="$temporary_directory/symlink-archive.dump"
ln -s -- "$symlink_real_archive" "$symlink_archive"
cp -- "$symlink_real_archive.sha256" "$symlink_archive.sha256"
cp -- "$symlink_real_archive.manifest" "$symlink_archive.manifest"
chmod 600 "$symlink_archive.sha256" "$symlink_archive.manifest"
expect_failure "$symlink_archive"

symlink_sidecars=$(make_fixture symlink-sidecars)
mv -- "$symlink_sidecars.sha256" "$symlink_sidecars.sha256.real"
ln -s -- "$symlink_sidecars.sha256.real" "$symlink_sidecars.sha256"
expect_failure "$symlink_sidecars"

symlink_manifest=$(make_fixture symlink-manifest)
mv -- "$symlink_manifest.manifest" "$symlink_manifest.manifest.real"
ln -s -- "$symlink_manifest.manifest.real" "$symlink_manifest.manifest"
expect_failure "$symlink_manifest"

parent_confusion=$(make_fixture parent-confusion)
expect_failure "$(dirname -- "$parent_confusion")/../$(basename -- "$(dirname -- "$parent_confusion")")/$(basename -- "$parent_confusion")"

echo "Local PostgreSQL logical backup verifier tests passed."
