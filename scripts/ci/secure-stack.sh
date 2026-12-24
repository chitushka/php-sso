#!/bin/sh
set -eu
project="sso-secure-$$"
stack() {
    docker compose -p "$project" -f scripts/ci/secure-stack.yml "$@"
}
trap 'stack down -v' EXIT
stack up -d --wait postgres
stack exec -T -u postgres postgres sh /roles.sh
stack run --rm -e SSO_DATABASE_URL_FILE=/trust/migrator cli php yii migrate --interactive=0
stack exec -T -u postgres postgres psql -d sso -f /operator/grants.sql
stack run --rm cli php yii deployment/check
stack run --rm -e SSO_DATABASE_URL_FILE=/trust/cleanup cli php yii cleanup/run
stack up -d https-proxy
stack run --rm cli php -d openssl.cafile=/trust/https-proxy.crt tests/Integration/secure_stack.php
if [ -n "${SSO_LOAD_WORKERS:-}" ]; then
    stack run --rm cli php tests/Integration/load.php "$SSO_LOAD_WORKERS" "${SSO_LOAD_ITERATIONS:-5}"
fi
stack exec -T postgres sh /restore.sh
stack run --rm certificates
stack exec -T -u postgres postgres psql -d sso -c 'SELECT pg_reload_conf()'
stack exec -T https-proxy nginx -s reload
stack run --rm cli php -d openssl.cafile=/trust/https-proxy.crt tests/Integration/secure_stack.php
