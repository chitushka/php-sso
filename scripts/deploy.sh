#!/bin/sh
set -eu
: "$SSO_APP_DIGEST" "$SSO_WEB_DIGEST" "$SSO_RELEASE_PUBKEY" "$SSO_SMOKE_ENV" "$SSO_BACKUP_DIR"
exec 9>/var/lock/sso-deploy.lock
flock -n 9
export COMPOSE_FILE=docker-compose.yml:docker-compose.production.yml:docker-compose.release.yml
compose() {
    docker compose --profile operations "$@"
}
for image in "$SSO_APP_DIGEST" "$SSO_WEB_DIGEST"; do
    echo "$image" | grep -Eq '^[a-zA-Z0-9._:/-]+@sha256:[0-9a-f]{64}$'
    cosign verify --key "$SSO_RELEASE_PUBKEY" "$image" >/dev/null
    docker pull "$image"
done
cosign verify-blob --key "$SSO_RELEASE_PUBKEY" --bundle "$SSO_RELEASE_BUNDLE" "$SSO_RELEASE_MANIFEST" >/dev/null
grep -Fx "app=$SSO_APP_DIGEST" "$SSO_RELEASE_MANIFEST"
grep -Fx "web=$SSO_WEB_DIGEST" "$SSO_RELEASE_MANIFEST"
compose config --quiet
: "$SSO_INGRESS_COMMAND"
"$SSO_INGRESS_COMMAND" drain
compose run --rm maintenance-on
compose stop -t 45 https-proxy web app delivery-worker cleanup-scheduler
sh scripts/backup.sh
compose run --rm migrate
compose exec -T -u postgres postgres psql -d sso -f /operator/grants.sql
compose run --rm app php yii deployment/check
compose up -d --no-build app web https-proxy
# Доступ к внешнему ingress закрыт до успешного smoke.
compose run --rm maintenance-off
trap 'compose run --rm maintenance-on' EXIT
compose --profile test run --rm --no-deps --env-from-file "$SSO_SMOKE_ENV" test \
    php tests/Integration/deployment_smoke.php
compose --profile test run --rm --no-deps --env-from-file "$SSO_SMOKE_ENV" test \
    php tests/Integration/deployment_authenticated_smoke.php
compose up -d --no-build delivery-worker cleanup-scheduler
"$SSO_INGRESS_COMMAND" resume
trap - EXIT
