#!/bin/sh
set -eu
test "$SSO_ENV" = test
umask 077
export BACKUP_PATH=/tmp/archive BACKUP_KEY_VERSION=fixture APP_DIGEST=fixture WEB_DIGEST=fixture
mkdir -p "$BACKUP_PATH" /run/secrets
cp /trust/postgres.crt /run/secrets/postgres-ca
printf '%s\n' '[backup]' 'host=postgres' 'dbname=sso' 'user=sso_backup' > /run/secrets/backup-service
echo 'postgres:5432:sso:sso_backup:fixture-only-backup' > /run/secrets/backup-pass
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=backup-fixture' \
    -keyout /run/secrets/backup-private -out /run/secrets/backup-certificate 2>/dev/null
sh /operator/backup.sh
export RESTORE_PATH=$(find "$BACKUP_PATH" -mindepth 1 -maxdepth 1 -type d)
export RESTORE_DATABASE=sso_restore_fixture
chown -R postgres:postgres /run/secrets "$BACKUP_PATH"
runuser -u postgres -- createdb "$RESTORE_DATABASE"
runuser -u postgres -- sh /operator/restore.sh
runuser -u postgres -- psql -XAt -v ON_ERROR_STOP=1 -d "$RESTORE_DATABASE" -c 'SELECT count(*) FROM users' | grep -Eq '^[1-9][0-9]*$'
echo "Encrypted backup and restore passed"
