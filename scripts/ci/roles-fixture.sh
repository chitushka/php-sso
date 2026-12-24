#!/bin/sh
set -eu
sed '/^\\password/d' /operator/roles.sql | psql -v ON_ERROR_STOP=1 -d sso
for role in migrator runtime cleanup backup; do
    psql -v ON_ERROR_STOP=1 -d sso -c "ALTER ROLE sso_$role PASSWORD 'fixture-only-$role'"
done
