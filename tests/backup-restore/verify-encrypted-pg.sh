#!/usr/bin/env bash
set -Eeuo pipefail

repository_root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
backup_script="$repository_root/scripts/backup-encrypted.sh"
pitr_script="$repository_root/scripts/pitr-rehearsal.sh"

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/heapcare-enc-pg.XXXXXX")
trap 'rm -rf -- "$tmp_dir"' EXIT
chmod 700 "$tmp_dir"

source_db="compilecare_enc_source"
kept_db="compilecare_enc_kept"
wrong_key_db="compilecare_enc_wrongkey"
corrupt_db="compilecare_enc_corrupt"

for db in "$source_db" "$kept_db" "$wrong_key_db" "$corrupt_db"; do
  dropdb --if-exists --maintenance-db=postgres "$db" >/dev/null
done

createdb --maintenance-db=postgres "$source_db"
psql -X -v ON_ERROR_STOP=1 --dbname="$source_db" <<'SQL'
CREATE TABLE encrypted_backup_probe (
  id integer PRIMARY KEY,
  marker text NOT NULL
);
INSERT INTO encrypted_backup_probe (id, marker)
VALUES (1, 'synthetic-enc-001'), (2, 'synthetic-enc-002'), (3, 'synthetic-enc-003');
SQL

pass_file="$tmp_dir/backup.pass"
wrong_pass_file="$tmp_dir/wrong.pass"
printf 'synthetic-pg-integration-passphrase-1\n' > "$pass_file"
printf 'synthetic-pg-integration-wrong-pass-2\n' > "$wrong_pass_file"
chmod 600 "$pass_file" "$wrong_pass_file"

custom_enc="$tmp_dir/source-custom.dump.enc"
tar_enc="$tmp_dir/source-tar.tar.gz.enc"

# 1. Create encrypted custom & tar backups
PGDATABASE="$source_db" bash "$backup_script" backup "$custom_enc" \
  --format custom \
  --passphrase-file "$pass_file" \
  --key-id "kms:ci-synthetic-custom"

PGDATABASE="$source_db" bash "$backup_script" backup "$tar_enc" \
  --format tar \
  --passphrase-file "$pass_file" \
  --key-id "kms:ci-synthetic-tar"

# 2. Verify archives (no DB mutation)
bash "$backup_script" verify "$custom_enc" --passphrase-file "$pass_file"
bash "$backup_script" verify "$tar_enc" --passphrase-file "$pass_file"

# 3. Non-destructive restore-verify (auto-creates & drops ephemeral DB)
bash "$backup_script" restore-verify "$custom_enc" \
  --passphrase-file "$pass_file" \
  --min-tables 1 \
  --verify-sql "SELECT count(*) FROM encrypted_backup_probe HAVING count(*) = 3;"

bash "$backup_script" restore-verify "$tar_enc" \
  --passphrase-file "$pass_file" \
  --min-tables 1 \
  --verify-sql "SELECT count(*) FROM encrypted_backup_probe HAVING count(*) = 3;"

# 4. Explicit --target-db --keep-db verification + check source DB isolation
bash "$backup_script" restore-verify "$custom_enc" \
  --passphrase-file "$pass_file" \
  --target-db "$kept_db" \
  --keep-db \
  --min-tables 1

restored_count=$(psql -X -qAt -v ON_ERROR_STOP=1 --dbname="$kept_db" \
  --command="SELECT count(*) FROM encrypted_backup_probe;")
[[ "$restored_count" == "3" ]] || { echo "Expected 3 rows in kept DB, got $restored_count" >&2; exit 1; }

# Refuse restoring into existing DB or source DB
if bash "$backup_script" restore-verify "$custom_enc" --passphrase-file "$pass_file" --target-db "$kept_db" >/dev/null 2>&1; then
  echo "Unexpectedly allowed restore-verify into existing DB." >&2
  exit 1
fi
if bash "$backup_script" restore-verify "$custom_enc" --passphrase-file "$pass_file" --target-db "$source_db" >/dev/null 2>&1; then
  echo "Unexpectedly allowed restore-verify into source DB." >&2
  exit 1
fi

# 5. Wrong-key failure must fail closed and NOT create target DB
if bash "$backup_script" restore-verify "$custom_enc" --passphrase-file "$wrong_pass_file" --target-db "$wrong_key_db" >/dev/null 2>&1; then
  echo "Wrong-key restore-verify unexpectedly succeeded." >&2
  exit 1
fi
wrong_exists=$(psql -X -qAt --dbname=postgres --command="SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = '$wrong_key_db');")
[[ "$wrong_exists" == "f" ]] || { echo "Target DB should not be created on wrong key." >&2; exit 1; }

# 6. Corrupt archive failure must fail closed and NOT create target DB
corrupt_enc="$tmp_dir/corrupt-custom.dump.enc"
cp -- "$custom_enc" "$corrupt_enc"
cp -- "$custom_enc.manifest.json" "$corrupt_enc.manifest.json"
sed "s/$(basename -- "$custom_enc")/$(basename -- "$corrupt_enc")/" "$custom_enc.sha256" > "$corrupt_enc.sha256"
chmod 600 "$corrupt_enc" "$corrupt_enc.sha256" "$corrupt_enc.manifest.json"
printf 'corrupt' >> "$corrupt_enc"

if bash "$backup_script" restore-verify "$corrupt_enc" --passphrase-file "$pass_file" --target-db "$corrupt_db" >/dev/null 2>&1; then
  echo "Corrupt-archive restore-verify unexpectedly succeeded." >&2
  exit 1
fi
corrupt_exists=$(psql -X -qAt --dbname=postgres --command="SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = '$corrupt_db');")
[[ "$corrupt_exists" == "f" ]] || { echo "Target DB should not be created on corrupt archive." >&2; exit 1; }

# 7. Clean up synthetic DBs
for db in "$source_db" "$kept_db"; do
  dropdb --if-exists --maintenance-db=postgres "$db" >/dev/null
done

# 8. Real PITR WAL + pg_basebackup + recovery_target_time rehearsal
bash "$pitr_script" run-local

echo "PostgreSQL M37 encrypted backup, restore-verify, and PITR rehearsal passed."
