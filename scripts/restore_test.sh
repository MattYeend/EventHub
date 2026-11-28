#!/usr/bin/env bash
# Proves a backup can be restored: loads it into a throwaway MySQL container and compares row
# counts with the manifest written by backup.sh (ISO 27001 A.8.13).
#
#   export BACKUP_PASSPHRASE=...
#   scripts/restore_test.sh backups/eventhub-<timestamp>.sql.gz.enc
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

backup="${1:?Usage: scripts/restore_test.sh backups/<file>.sql.gz.enc}"
: "${BACKUP_PASSPHRASE:?Set BACKUP_PASSPHRASE first}"
[ -f "$backup" ] || { echo "No such backup: $backup" >&2; exit 1; }
[ -f "$backup.counts" ] || { echo "Missing manifest: $backup.counts" >&2; exit 1; }

echo "Checking the checksum"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c "$backup.sha256"
else
  shasum -a 256 -c "$backup.sha256"
fi

name="eventhub-restore-test"
root_pw="$(openssl rand -hex 16)"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

echo "Starting a throwaway MySQL container"
docker run -d --name "$name" -e MYSQL_ROOT_PASSWORD="$root_pw" -e MYSQL_DATABASE=restore_check \
  mysql:8.4 >/dev/null

# The image starts a temporary server first, so wait for the end of initialisation, then ping.
for _ in $(seq 1 90); do
  docker logs "$name" 2>&1 | grep -q "MySQL init process done" && break
  sleep 2
done
for _ in $(seq 1 60); do
  docker exec -e MYSQL_PWD="$root_pw" "$name" mysqladmin ping -uroot --silent >/dev/null 2>&1 && break
  sleep 2
done
docker exec -e MYSQL_PWD="$root_pw" "$name" mysqladmin ping -uroot --silent >/dev/null

echo "Restoring"
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:BACKUP_PASSPHRASE -in "$backup" \
  | gunzip \
  | docker exec -i -e MYSQL_PWD="$root_pw" "$name" mysql -uroot restore_check

echo "Comparing row counts with the manifest"
status=0
while read -r table expected; do
  actual="$(docker exec -e MYSQL_PWD="$root_pw" "$name" \
    mysql -N -B -uroot restore_check -e "SELECT COUNT(*) FROM ${table}" < /dev/null)"
  if [ "$actual" = "$expected" ]; then
    printf '  ok       %-18s %s\n' "$table" "$actual"
  else
    printf '  MISMATCH %-18s manifest=%s restored=%s\n' "$table" "$expected" "$actual"
    status=1
  fi
done < "$backup.counts"

partitions="$(docker exec -e MYSQL_PWD="$root_pw" "$name" mysql -N -B -uroot restore_check -e \
  "SELECT COUNT(*) FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA='restore_check' AND TABLE_NAME='events' AND PARTITION_NAME IS NOT NULL" < /dev/null)"
if [ "$partitions" -gt 0 ]; then
  echo "  ok       events partitions   $partitions"
else
  echo "  MISSING  events partitions"
  status=1
fi

if [ "$status" -eq 0 ]; then
  echo "Restore test PASSED"
else
  echo "Restore test FAILED" >&2
fi
exit "$status"