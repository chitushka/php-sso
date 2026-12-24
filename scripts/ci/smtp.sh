#!/bin/sh
set -eu
test "$SSO_ENV" = test
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=127.0.0.1' \
    -addext 'subjectAltName=IP:127.0.0.1' -keyout "$tmp/key" -out "$tmp/cert" 2>/dev/null
php tests/Integration/smtp_flow.php "$tmp/cert" "$tmp/key"
