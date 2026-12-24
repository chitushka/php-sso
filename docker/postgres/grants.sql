\set ON_ERROR_STOP on
BEGIN;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO sso_backup;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO sso_backup;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sso_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    ldap_providers, users, sessions, oauth_clients, oauth_authorization_codes, oidc_signing_keys,
    refresh_tokens, login_attempts, roles, permissions, role_permissions, user_roles, user_consents,
    one_time_tokens, mfa_recovery_codes, groups, group_roles, user_groups, ldap_group_mappings,
    identity_providers, federated_identities, cache, revoked_access_tokens, rate_limit_buckets,
    metric_counters, broker_login_states, pending_authorizations, delivery_outbox, session_clients TO sso_runtime;
GRANT SELECT, INSERT ON installation, audit_logs TO sso_runtime;
GRANT SELECT ON migration TO sso_runtime;
GRANT SELECT, DELETE ON sessions, oauth_authorization_codes, refresh_tokens, one_time_tokens,
    login_attempts, revoked_access_tokens, rate_limit_buckets, broker_login_states,
    pending_authorizations, audit_logs, delivery_outbox TO sso_cleanup;
GRANT SELECT, INSERT, UPDATE, DELETE ON metric_counters TO sso_cleanup;
GRANT SELECT, INSERT, UPDATE, DELETE ON cache TO sso_cleanup;
COMMIT;
