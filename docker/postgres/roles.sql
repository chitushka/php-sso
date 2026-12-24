\set ON_ERROR_STOP on
BEGIN;
REVOKE ALL ON DATABASE sso FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE ROLE sso_migrator LOGIN;
CREATE ROLE sso_runtime LOGIN;
CREATE ROLE sso_cleanup LOGIN;
CREATE ROLE sso_backup LOGIN;
GRANT CONNECT ON DATABASE sso TO sso_migrator, sso_runtime, sso_cleanup, sso_backup;
GRANT USAGE ON SCHEMA public TO sso_runtime, sso_cleanup, sso_backup;
GRANT USAGE, CREATE ON SCHEMA public TO sso_migrator;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
COMMIT;
\password sso_migrator
\password sso_runtime
\password sso_cleanup
\password sso_backup
