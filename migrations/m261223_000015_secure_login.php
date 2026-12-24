<?php

use yii\db\Migration;

class m261223_000015_secure_login extends Migration
{
    public function safeUp()
    {
        $this->db->pdo->exec(<<<'SQL'
ALTER TABLE one_time_tokens ADD auth_method text, ADD enrollment_hash text;
CREATE TABLE pending_authorizations (
    id text PRIMARY KEY, browser_hash text NOT NULL, params jsonb NOT NULL,
    session_hash text NOT NULL, step text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '5 minutes'
);
CREATE INDEX pending_expiry ON pending_authorizations(expires_at);
CREATE TABLE installation (initialized boolean PRIMARY KEY CHECK (initialized));
INSERT INTO installation SELECT true WHERE EXISTS (SELECT FROM users)
 OR EXISTS (SELECT FROM audit_logs WHERE action = 'bootstrap_completed');
CREATE FUNCTION mark_initialized() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO installation VALUES (true) ON CONFLICT DO NOTHING;
    RETURN NEW;
END $$;
CREATE TRIGGER mark_initialized AFTER INSERT ON users FOR EACH ROW EXECUTE FUNCTION mark_initialized();
ALTER TABLE identity_providers ADD issuer text, ADD jwks_url text, ADD signing_alg text NOT NULL DEFAULT 'RS256'
 CHECK (signing_alg = 'RS256');
UPDATE identity_providers SET enabled = false;
ALTER TABLE broker_login_states ADD nonce text, ADD verifier text, ADD provider_version text;
ALTER TABLE users ADD ldap_subject text, ADD mfa_reenroll boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX ldap_identity ON users(ldap_provider_id, ldap_subject) WHERE ldap_subject IS NOT NULL;
CREATE UNIQUE INDEX single_active_directory ON ldap_providers(enabled) WHERE enabled;
ALTER TABLE sessions ADD auth_method text, ADD mfa_verified boolean NOT NULL DEFAULT false;
ALTER TABLE oauth_authorization_codes ADD auth_time bigint, ADD auth_method text, ADD mfa_verified boolean;
ALTER TABLE refresh_tokens ADD auth_method text, ADD mfa_verified boolean;
SQL
        );
    }

    public function safeDown()
    {
        $this->db->pdo->exec(<<<'SQL'
ALTER TABLE refresh_tokens DROP auth_method, DROP mfa_verified;
ALTER TABLE oauth_authorization_codes DROP auth_time, DROP auth_method, DROP mfa_verified;
ALTER TABLE sessions DROP auth_method, DROP mfa_verified;
DROP INDEX single_active_directory;
DROP INDEX ldap_identity;
ALTER TABLE users DROP ldap_subject, DROP mfa_reenroll;
ALTER TABLE broker_login_states DROP nonce, DROP verifier, DROP provider_version;
ALTER TABLE identity_providers DROP issuer, DROP jwks_url, DROP signing_alg;
DROP TRIGGER mark_initialized ON users;
DROP FUNCTION mark_initialized();
DROP TABLE installation;
DROP TABLE pending_authorizations;
ALTER TABLE one_time_tokens DROP auth_method, DROP enrollment_hash;
SQL
        );
    }
}
