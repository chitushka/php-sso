#!/bin/sh
set -eu
# Контекст создаётся из отслеживаемых файлов без локальных данных оператора.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/src"
git archive HEAD | tar -x -C "$work/src"
docker run --rm -e SSO_ENV=test -v "$work/src:/source:ro" sso-php-test:latest php scripts/ci/secret_scan.php /source
cd "$work/src"
openssl rand -hex 48 > "$work/marker"
for file in .env.staging web/.env.local web/operator.key web/credentials.json web/db.dump; do
    cp "$work/marker" "$file"
done
# Проверяем также файлы, которые не попали бы в финальный слой.
docker build --target test -t sso-php-test:latest .
docker build --target production -t sso-php-app:latest .
docker build -f docker/nginx/Dockerfile -t sso-php-web:latest .
for image in sso-php-app sso-php-test sso-php-web; do
    docker image save "$image:latest" -o "$work/image.tar"
    docker run --rm -e SSO_ENV=test -v "$work:/check:ro" python:3.13-slim@sha256:09a17cad02668ae61ece136b4fd36ac3849e14f670ebedb637ea3e15580525bc \
        python /check/src/scripts/ci/scan_layers.py /check/image.tar /check/marker
done
