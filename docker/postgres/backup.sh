#!/bin/sh
set -eu
umask 077
: "$BACKUP_PATH" "$BACKUP_KEY_VERSION" "$APP_DIGEST" "$WEB_DIGEST"
case "$BACKUP_KEY_VERSION" in ''|*[!A-Za-z0-9._-]*) exit 1 ;; esac
export PGSERVICEFILE=/run/secrets/backup-service PGSERVICE=backup
export PGSSLMODE=verify-full PGSSLROOTCERT=/run/secrets/postgres-ca
export PGPASSFILE=/run/secrets/backup-pass
stamp=$(date -u +%Y%m%dT%H%M%SZ)
tmp=$(mktemp -d "$BACKUP_PATH/.pending.XXXXXXXX")
trap 'rm -f /tmp/backup.dump' EXIT
pg_dump --format=custom --no-owner --no-privileges --serializable-deferrable --file=/tmp/backup.dump
openssl cms -encrypt -binary -aes-256-gcm -outform DER -in /tmp/backup.dump \
    -out "$tmp/database.cms" /run/secrets/backup-certificate
schema=$(psql -XAt -v ON_ERROR_STOP=1 -c 'SELECT version FROM migration ORDER BY version DESC LIMIT 1')
printf '%s\n' "created=$stamp" "schema=$schema" "key_version=$BACKUP_KEY_VERSION" \
    "app=$APP_DIGEST" "web=$WEB_DIGEST" > "$tmp/manifest"
cd "$tmp"
sha256sum database.cms manifest > SHA256SUMS
sha256sum -c SHA256SUMS
cd "$BACKUP_PATH"
mv -T "$tmp" "$stamp"
find . -mindepth 1 -maxdepth 1 -type d -name '20??????T??????Z' -mtime +30 -exec rm -r -- {} +
