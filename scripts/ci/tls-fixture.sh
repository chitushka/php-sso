#!/bin/sh
set -eu
test "$SSO_ENV" = test
umask 077
for host in postgres https-proxy; do
    dir="/$host"
    if [ ! -s "$dir/ca.key" ]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj "/CN=$host-fixture" \
            -keyout "$dir/ca.key" -out "/trust/$host.crt" 2>/dev/null
    fi
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$host" \
        -keyout "$dir/server.key" -out /tmp/leaf.csr 2>/dev/null
    echo "subjectAltName=DNS:$host" >/tmp/ext
    openssl x509 -req -in /tmp/leaf.csr -CA "/trust/$host.crt" -CAkey "$dir/ca.key" \
        -CAcreateserial -days 1 -extfile /tmp/ext -out "$dir/server.crt"
    openssl verify -CAfile "/trust/$host.crt" -verify_hostname "$host" "$dir/server.crt"
    if openssl verify -attime "$(( $(date +%s) + 100000 ))" -CAfile "/trust/$host.crt" "$dir/server.crt" 2>/dev/null; then
        exit 1
    fi
    chmod 644 "$dir/server.crt" "/trust/$host.crt"
done
chown 999:999 /postgres/server.key
chown 101:101 /https-proxy/server.key
for role in migrator runtime cleanup; do
    echo "postgres://sso_$role:fixture-only-$role@postgres:5432/sso?sslmode=verify-full&sslrootcert=/trust/postgres.crt" >"/trust/$role"
    chown 33:33 "/trust/$role"
done
for key in jwt encryption; do
    if [ ! -s "/trust/$key" ]; then openssl rand -hex 48 >"/trust/$key"; fi
    chown 33:33 "/trust/$key"
done
