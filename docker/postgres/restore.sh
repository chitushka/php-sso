#!/bin/sh
set -eu
umask 077
: "$RESTORE_PATH" "$RESTORE_DATABASE"
case "$RESTORE_DATABASE" in sso_restore_*) ;; *) exit 1 ;; esac
cd "$RESTORE_PATH"
sha256sum -c SHA256SUMS
trap 'rm -f /tmp/restore.dump' EXIT
openssl cms -decrypt -binary -inform DER -in database.cms -out /tmp/restore.dump \
    -recip /run/secrets/backup-certificate -inkey /run/secrets/backup-private
pg_restore --exit-on-error --single-transaction --no-owner --no-privileges \
    --dbname="$RESTORE_DATABASE" /tmp/restore.dump
