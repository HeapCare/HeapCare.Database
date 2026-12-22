# Disaster Recovery, Encrypted Offsite Backup & PITR Runbook (M37)

> **Governance boundary:** The scripts and schema in this repository implement **technical verification foundations** (authenticated backup encryption, checksum/manifest verification, non-destructive restore checks, and ephemeral local PITR rehearsal). They do **not** satisfy external **RPO/RTO SLA approval**, **KMS/HSM key governance**, or **offsite WORM storage/residency sign-off**.

## 1. Technical foundations implemented

| Artifact | Purpose |
|---|---|
| [scripts/backup-encrypted.sh](../scripts/backup-encrypted.sh) | Creates compressed `custom` or `tar.gz` logical backups with OpenSSL `AES-256-CBC-HMAC-SHA256-PBKDF2-600K` (Encrypt-then-MAC) authenticated encryption, `.sha256` sidecars, `.manifest.json` metadata, and non-destructive `verify` / `restore-verify` flows. |
| [docs/backup-manifest.schema.json](backup-manifest.schema.json) | JSON Schema (`1.0`) requiring `keyId`, `createdAtUtc`, `sha256`, `database`, `encryptionAlgorithm`, `format`, `compressed`, `encrypted`, `sizeBytes`, and `pgDumpVersion`. |
| [scripts/pitr-rehearsal.sh](../scripts/pitr-rehearsal.sh) | Exercises PostgreSQL WAL archiving (`archive_mode=on`), `pg_basebackup`, `restore_command`, `recovery_target_time`, and promotion verification (`run-local` and `verify-config`). |
| [scripts/sql/pitr-verify.sql](../scripts/sql/pitr-verify.sql) | Synthetic SQL verification probe asserting pre-target rows exist, post-target rows are excluded, and `pg_is_in_recovery()` is `false`. |

## 2. Encrypted backup & non-destructive verification workflow

### 2.1 Creating an encrypted backup
Supply the passphrase via an owner-only (`0400`/`0600`) file (`--passphrase-file`) or environment variable (`--passphrase-env`), plus non-secret key metadata (`--key-id`). Never hardcode keys or pass literal secrets in CLI arguments.

```bash
PGHOST=db.example.internal PGPORT=5432 PGUSER=compilecare_backup PGDATABASE=compilecare \
  bash scripts/backup-encrypted.sh backup /secure-backups/compilecare-daily.dump.enc \
    --format custom \
    --passphrase-file /run/secrets/backup-passphrase \
    --key-id kms:heapcare-backup-v1
```

This publishes atomically with `0600` permissions:
- `compilecare-daily.dump.enc` (`HCENC01` header + AES-256-CBC ciphertext + 32-byte HMAC-SHA256 tag)
- `compilecare-daily.dump.enc.sha256`
- `compilecare-daily.dump.enc.manifest.json`

### 2.2 Verifying an encrypted backup (read-only / no DB writes)
Verifies file modes, symlink rejection, `.sha256` sidecar, `.manifest.json` required fields, Encrypt-then-MAC authentication tag (failing closed on wrong key or tampered bytes BEFORE decryption), `plaintextSha256`, and `pg_restore --list`:

```bash
bash scripts/backup-encrypted.sh verify /secure-backups/compilecare-daily.dump.enc \
  --passphrase-file /run/secrets/backup-passphrase
```

### 2.3 Non-destructive restore verification into an ephemeral database
Creates a fresh ephemeral database (or uses caller-supplied `--target-db`), refuses to target the source database or overwrite any existing database, restores in a single transaction, runs optional `--min-tables` / `--verify-sql` probes, and drops the ephemeral database on exit (unless `--keep-db` is explicitly supplied):

```bash
PGHOST=verify-pg.internal PGPORT=5432 PGUSER=compilecare_restore \
  bash scripts/backup-encrypted.sh restore-verify /secure-backups/compilecare-daily.dump.enc \
    --passphrase-file /run/secrets/backup-passphrase \
    --min-tables 10
```

## 3. Point-in-Time Recovery (PITR) rehearsal workflow

Run the self-contained synthetic PostgreSQL 16 WAL + `pg_basebackup` + `recovery_target_time` rehearsal:

```bash
bash scripts/pitr-rehearsal.sh run-local
```

Or validate an existing physical basebackup + WAL archive directory + UTC recovery target without modifying data:

```bash
bash scripts/pitr-rehearsal.sh verify-config \
  --basebackup-dir /secure-backups/basebackup \
  --wal-dir /secure-backups/wal \
  --target-time 2026-12-21T15:00:00Z \
  --output-snippet /tmp/recovery.auto.conf.snippet
```

## 4. External Governance & Sign-Off Gates (Required Before Production Activation)

The following controls are **external to repository code** and MUST remain marked **NOT APPROVED** until signed off in [the Production Recovery Plan and Drill Record](production-recovery-drill-template.md):

1. **KMS / Key Governance Gate (External Security/Infra Approval):**
   - Managed KMS/HSM envelope key creation, dual-control key policy, automated rotation cadence, and break-glass key-recovery procedure.
   - Separation of backup-write vs backup-decrypt permissions (no runtime API identity may hold offsite backup-delete or global KMS decrypt permissions).
2. **Offsite Immutable Storage & Residency Gate (External Infra/Compliance Approval):**
   - Cross-AZ / cross-region offsite bucket located in approved Indian data-residency region (DPDP / healthcare retention compliance).
   - Object Lock / WORM immutability retention policies preventing ransomware or compromised-host deletion.
   - TLS-in-transit + SSE-KMS at-rest verified on the offsite bucket.
3. **Hospital / Business Owner RPO & RTO Sign-Off Gate (External Clinical/Business Approval):**
   - Formal numeric RPO (e.g., max acceptable WAL loss window) and RTO (e.g., max database restore + verification + DNS/routing cutover time) signed off per hospital/tenant tier.
   - Automated staleness/failure alerting (missing backup, WAL archive lag, failed restore-verify job) wired to on-call escalation.
   - Periodic isolated production-representative restore drill completed and recorded in [the Drill Record](production-recovery-drill-template.md).
