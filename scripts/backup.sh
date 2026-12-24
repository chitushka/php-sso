#!/bin/sh
set -eu
: "$SSO_BACKUP_DIR" "$SSO_BACKUP_ALERT_COMMAND"
trap 'status=$?; if [ "$status" -ne 0 ]; then "$SSO_BACKUP_ALERT_COMMAND" backup-failed; fi' EXIT
mountpoint -q "$SSO_BACKUP_DIR"
docker compose -f docker-compose.yml -f docker-compose.production.yml -f docker-compose.backup.yml \
    run --rm --no-deps backup
