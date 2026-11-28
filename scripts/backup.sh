#!/usr/bin/env bash
# Encrypted logical backup of the EventHub database (ISO 27001 A.8.13).
#
#   export BACKUP_PASSPHRASE="$(openssl rand -base64 24)"   # keep it in a password manager
#   scripts/backup.sh
#
# Writes backups/eventhub-<UTC timestamp>.sql.gz.enc, a .sha256 checksum and a .counts manifest.
# Run it on a quiet system if you want the manifest to match the dump exactly.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

: "${BACKUP_PASSPHRASE:?Set BACKUP_PASSPHRASE first, and store it in a password manager}"

mkdir -p backups
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="backups/eventhub-${stamp}.sql.gz.enc"

# The dump runs inside the database container as the migration account. pipefail makes a
# failure anywhere in the pipeline fail the whole script.
docker compose exec -T db sh -c \
  'MYSQL_PWD="$MYSQL_PASSWORD" mysqldump --single-transaction --no-tablespaces -u"$MYSQL_USER" "$MYSQL_DATABASE"' \
  | gzip -9 \
  | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -pass env:BACKUP_PASSPHRASE -out "$out"

if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$out" > "$out.sha256"
else
  shasum -a 256 "$out" > "$out.sha256"
fi

# Row counts recorded at backup time, compared by restore_test.sh.
: > "$out.counts"
for table in users sessions audit_log audit_chain events user_mfa schema_migrations; do
  count="$(docker compose exec -T db sh -c \
    "MYSQL_PWD=\"\$MYSQL_PASSWORD\" mysql -N -B -u\"\$MYSQL_USER\" \"\$MYSQL_DATABASE\" -e 'SELECT COUNT(*) FROM ${table}'")"
  printf '%s %s\n' "$table" "$count" >> "$out.counts"
done

echo "Wrote $out"