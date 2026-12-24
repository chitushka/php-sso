<?php

namespace app\services;

use app\components\Rfc3339;
use app\models\LoginAttempt;
use app\models\OAuthClient;
use app\models\Session;
use app\models\User;
use app\services\contracts\ClockInterface;
use app\services\contracts\RandomGeneratorInterface;
use app\services\results\ServiceError;
use app\services\results\ServiceResult;
use yii\db\Expression;
use yii\web\Cookie;
use yii\web\Request;

class AuthService
{
    private LdapService $ldap;
    private MetricsService $metrics;
    private MfaService $mfa;
    private JwtService $jwt;
    private ClockInterface $clock;
    private RandomGeneratorInterface $random;

    public function __construct(
        ?LdapService $ldap = null,
        ?MetricsService $metrics = null,
        ?MfaService $mfa = null,
        ?JwtService $jwt = null,
        ?ClockInterface $clock = null,
        ?RandomGeneratorInterface $random = null
    ) {
        $this->ldap = $ldap ?? new LdapService();
        $this->metrics = $metrics ?? new MetricsService();
        $this->mfa = $mfa ?? new MfaService();
        $this->jwt = $jwt ?? new JwtService();
        $this->clock = $clock ?? new SystemClock();
        $this->random = $random ?? new SecureRandomGenerator();
    }

    public function login(array $body, Request $request): ServiceResult
    {
        $login = trim((string)($body['username'] ?? ''));
        $password = (string)($body['password'] ?? '');
        $ip = (string)$request->userIP;

        if ($this->isLocked($login, $ip)) {
            return $this->failure('login_rate_limited', 'too many failed attempts, try again later', 429);
        }

        if ($password === '' || strlen($password) > 512 || strpos($password, "\0") !== false) {
            $this->registerLoginFailure($login, $ip);
            return $this->failure('invalid_credentials', 'invalid credentials', 401);
        }

        $user = User::findOne(['username' => $login]);

        if ($user && $user->source === User::SOURCE_LOCAL) {
            if (!$user->password_hash) {
                PasswordHasher::hash($password);
            }
            if (
                !$user->password_hash || !PasswordHasher::verify($password, $user->password_hash)
                || $user->status !== User::STATUS_ACTIVE
            ) {
                $this->registerLoginFailure($login, $ip);
                return $this->failure('invalid_credentials', 'invalid credentials', 401);
            }
            if (PasswordHasher::needsRehash($user->password_hash)) {
                $hash = PasswordHasher::hash($password);
                $changed = User::updateAll(['password_hash' => $hash], [
                    'id' => $user->id, 'password_hash' => $user->password_hash, 'status' => User::STATUS_ACTIVE,
                ]);
                if (!$changed) {
                    return $this->failure('invalid_credentials', 'invalid credentials', 401);
                }
                $user->password_hash = $hash;
            }
        } else {
            $user = $this->ldap->authenticate($login, $password);
            if (!$user) {
                PasswordHasher::hash($password);
            }
            $this->metrics->event('ldap', $user ? 'success' : 'failure');
        }

        if (!$user || $user->status !== User::STATUS_ACTIVE) {
            $this->registerLoginFailure($login, $ip);
            return $this->failure('invalid_credentials', 'invalid credentials', 401);
        }

        $result = $this->finishLogin($user, $request, $user->source);
        if (isset($result->metadata['cookie'])) {
            $this->resetFailures($login, $ip);
        }
        return $result;
    }

    private function finishLogin(User $user, Request $request, string $method): ServiceResult
    {
        return ApplicationRuntime::db()->transaction(function () use ($user, $request, $method) {
            $current = AccountCredentials::lock($user->id);
            if (
                !$current || $current->status !== User::STATUS_ACTIVE
                || $current->tokens_invalid_before !== $user->tokens_invalid_before
                || $current->password_hash !== $user->password_hash || $current->source !== $user->source
            ) {
                return $this->failure('login_changed', 'authentication changed', 401);
            }
            if ($this->mfa->required($current)) {
                return ServiceResult::success(
                    $this->mfa->createLoginChallenge($current, $method, !$current->mfa_enabled)
                );
            }
            return $this->issueLogin($current, $request, $method, false);
        });
    }

    public function verifyMfaLogin(array $body, Request $request): ServiceResult
    {
        $mfaToken = (string)($body['mfa_token'] ?? $body['challenge_token'] ?? '');
        $mfa = $this->mfa;
        $user = $mfa->loginChallengeUser($mfaToken);
        if (!$user) {
            return $this->failure('invalid_mfa_token', 'invalid mfa token', 401);
        }

        $login = (string)$user->username;
        $ip = (string)$request->userIP;
        if ($this->isLocked($login, $ip)) {
            return $this->failure('login_rate_limited', 'too many failed attempts, try again later', 429);
        }

        $challenge = \app\models\OneTimeToken::findOne([
            'token_hash' => hash('sha256', $mfaToken), 'purpose' => 'mfa_login', 'user_id' => $user->id,
        ]);
        if (!$challenge) {
            return $this->failure('invalid_mfa_token', 'invalid mfa token', 401);
        }
        $code = (string)($body['code'] ?? '');
        $extra = [];
        if (!$user->mfa_enabled) {
            if ($challenge->enrollment_hash !== hash('sha256', (string)$user->mfa_secret)) {
                return $this->failure('invalid_mfa_token', 'invalid mfa token', 401);
            }
            $secret = (new CryptoService())->decrypt($user->mfa_secret);
            $enabled = $mfa->enable($user, $secret, $code);
            if ($enabled['status'] !== 200) {
                $this->registerLoginFailure($login, $ip);
                return $this->failure('invalid_mfa_code', 'invalid code', 401);
            }
            $extra['recovery_codes'] = $enabled['data']['recovery_codes'];
        } elseif (!$mfa->completeLoginChallenge($mfaToken, $user, $code)) {
            $this->registerLoginFailure($login, $ip);
            return $this->failure('invalid_mfa_code', 'invalid code', 401);
        }

        $this->resetFailures($login, $ip);
        $loginResult = $this->issueLogin($user, $request, $challenge->auth_method ?? $user->source, true);
        return $loginResult->isSuccess()
            ? ServiceResult::success($loginResult->data + $extra, 200, $loginResult->metadata)
            : $loginResult;
    }

    private function issueLogin(User $user, Request $request, string $method, bool $verified): ServiceResult
    {
        $sessionToken = $this->randomToken();
        $csrfToken = $this->randomToken();
        $now = $this->clock->now()->getTimestamp();
        $ttl = (int)ApplicationRuntime::param('sessionTtl');
        if ((new AdminInvariantService())->userIsActiveAdmin($user->id)) {
            $ttl = min($ttl, 28800);
        }
        $sessionExpiresAt = $now + $ttl;
        $session = new Session();
        $session->auth_method = $method;
        $session->mfa_verified = $verified;
        $session->user_id = $user->id;
        $session->token_hash = hash('sha256', $sessionToken);
        $session->ip = $request->userIP;
        $session->user_agent = $request->userAgent;
        $session->expires_at = gmdate('Y-m-d H:i:sP', $sessionExpiresAt);
        $transaction = ApplicationRuntime::db()->beginTransaction();
        try {
            $current = User::findBySql('SELECT * FROM users WHERE id = :id FOR UPDATE', [':id' => $user->id])->one();
            if (
                !$current || $current->status !== User::STATUS_ACTIVE
                || $current->tokens_invalid_before !== $user->tokens_invalid_before
                || $current->password_hash !== $user->password_hash
                || ($this->mfa->required($current) && !$verified)
                || ($verified && (!$current->mfa_enabled || $current->mfa_secret !== $user->mfa_secret))
            ) {
                $transaction->rollBack();
                return $this->failure('login_changed', 'authentication changed', 401);
            }
            if (!$session->save(false)) {
                throw new \RuntimeException('failed to persist session');
            }
            User::updateAll(['last_login_at' => new Expression('now()')], ['id' => $user->id]);
            AuditService::record($user->id, 'login_success', 'user', $user->id, true);
            $transaction->commit();
        } catch (\Throwable $exception) {
            if ($transaction->isActive) {
                $transaction->rollBack();
            }
            return $this->failure('session_create_failed', 'failed to create session', 500);
        }

        $jwt = $this->issueAccessToken($user, $now, $now, $verified);

        return ServiceResult::success([
            'access_token' => $jwt,
            'access_token_expires_at' => gmdate(
                'Y-m-d\\TH:i:s\\Z',
                $now + (int)ApplicationRuntime::param('accessTokenTtl')
            ),
            'session_expires_at' => gmdate('Y-m-d\\TH:i:s\\Z', $sessionExpiresAt),
            'csrf_token' => $csrfToken,
            'user' => $user->publicData(),
        ], 200, [
            'cookie' => new Cookie([
                'name' => 'sso_session',
                'value' => $sessionToken,
                'httpOnly' => true,
                'secure' => (bool)ApplicationRuntime::param('cookieSecure'),
                'sameSite' => Cookie::SAME_SITE_LAX,
                'path' => '/',
                'expire' => $sessionExpiresAt,
            ]),
            'csrf_cookie' => new Cookie([
                'name' => BrowserSecurityService::CSRF_COOKIE,
                'value' => $csrfToken,
                'httpOnly' => false,
                'secure' => (bool)ApplicationRuntime::param('cookieSecure'),
                'sameSite' => Cookie::SAME_SITE_LAX,
                'path' => '/',
                'expire' => $sessionExpiresAt,
            ]),
        ]);
    }

    public function issueFederatedLogin(User $user, Request $request): ServiceResult
    {
        return $this->finishLogin($user, $request, 'federated');
    }

    public function issueAccessToken(
        User $user,
        ?int $issuedAt = null,
        ?int $authTime = null,
        bool $verified = false
    ): string {
        $issuedAt = $issuedAt ?? $this->clock->now()->getTimestamp();
        return $this->jwt->issue($user->id, [
            'iss' => ApplicationRuntime::param('issuer'),
            'aud' => ApplicationRuntime::param('apiAudience'),
            'purpose' => JwtService::PURPOSE_FIRST_PARTY,
            'username' => $user->username,
            'email' => $user->email,
            'source' => $user->source,
            'auth_time' => $authTime ?? $issuedAt,
            'credential_version' => (string)$user->tokens_invalid_before,
            'mfa_verified' => $verified,
        ], null, $issuedAt);
    }

    public function currentUser(Request $request): ?User
    {
        return $this->authenticate($request)['user'];
    }

    public function authenticate(Request $request): array
    {
        $header = (string)$request->headers->get('Authorization', '');
        if (stripos($header, 'Bearer ') !== 0) {
            return ['user' => null, 'claims' => null, 'error' => 'missing bearer token'];
        }

        $claims = $this->jwt->verify(trim(substr($header, 7)));
        if (!$claims || !$this->hasValidAccessTokenProfile($claims)) {
            return ['user' => null, 'claims' => null, 'error' => 'invalid token'];
        }

        if (
            (bool)ApplicationRuntime::db()->createCommand(
                'SELECT EXISTS(SELECT 1 FROM revoked_access_tokens WHERE jti = :jti AND expires_at > now())',
                [':jti' => (string)$claims['jti']]
            )->queryScalar()
        ) {
            return ['user' => null, 'claims' => null, 'error' => 'token revoked'];
        }

        $purpose = (string)$claims['purpose'];
        if ($purpose === JwtService::PURPOSE_CLIENT_CREDENTIALS) {
            $client = OAuthClient::findOne([
                'id' => (string)$claims['sub'],
                'client_id' => (string)($claims['client_id'] ?? ''),
                'enabled' => true,
            ]);
            if (!$client) {
                return ['user' => null, 'claims' => null, 'error' => 'invalid token'];
            }
            return ['user' => null, 'client' => $client, 'claims' => $claims, 'error' => null];
        }

        if ($purpose === JwtService::PURPOSE_OAUTH_USER) {
            $client = OAuthClient::findOne([
                'client_id' => (string)$claims['client_id'],
                'enabled' => true,
            ]);
            if (!$client) {
                return ['user' => null, 'claims' => null, 'error' => 'invalid token'];
            }
        }

        $user = User::findOne(['id' => $claims['sub']]);
        if (!$user) {
            return ['user' => null, 'claims' => null, 'error' => 'invalid token'];
        }
        if ($user->status !== User::STATUS_ACTIVE || ($this->mfa->required($user) && empty($claims['mfa_verified']))) {
            return ['user' => null, 'claims' => null, 'error' => 'account is not active'];
        }

        if (
            array_key_exists('credential_version', $claims)
                ? $claims['credential_version'] !== (string)$user->tokens_invalid_before
                : ($user->tokens_invalid_before && ($claims['iat'] ?? 0) <= strtotime($user->tokens_invalid_before))
        ) {
            return ['user' => null, 'claims' => null, 'error' => 'token revoked'];
        }

        return ['user' => $user, 'client' => null, 'claims' => $claims, 'error' => null];
    }

    public function revokeAccessToken(Request $request): void
    {
        $authentication = $this->authenticate($request);
        $claims = $authentication['claims'];
        if (!$claims) {
            return;
        }
        ApplicationRuntime::db()->createCommand(
            'INSERT INTO revoked_access_tokens(jti, expires_at) VALUES (:jti, to_timestamp(:exp)) ON CONFLICT (jti) DO NOTHING',
            [':jti' => (string)$claims['jti'], ':exp' => (int)$claims['exp']]
        )->execute();
    }

    public function currentClaims(Request $request): ?array
    {
        return $this->authenticate($request)['claims'];
    }

    public function tokenAllowsPermission(array $claims, string $resource, string $action): bool
    {
        if (($claims['purpose'] ?? '') === JwtService::PURPOSE_FIRST_PARTY) {
            return true;
        }

        $scopes = preg_split('/\s+/', trim((string)($claims['scope'] ?? '')), -1, PREG_SPLIT_NO_EMPTY);
        return in_array($resource . ':' . $action, $scopes, true);
    }

    private function hasValidAccessTokenProfile(array $claims): bool
    {
        if (
            ($claims['iss'] ?? null) !== ApplicationRuntime::param('issuer')
            || ($claims['aud'] ?? null) !== ApplicationRuntime::param('apiAudience')
        ) {
            return false;
        }

        $purpose = $claims['purpose'] ?? null;
        if ($purpose === JwtService::PURPOSE_FIRST_PARTY) {
            return !array_key_exists('client_id', $claims);
        }
        if ($purpose === JwtService::PURPOSE_OAUTH_USER) {
            return is_string($claims['client_id'] ?? null) && $claims['client_id'] !== '';
        }
        if ($purpose === JwtService::PURPOSE_CLIENT_CREDENTIALS) {
            return is_string($claims['client_id'] ?? null) && $claims['client_id'] !== '';
        }

        return false;
    }

    public function userBySession(string $sessionToken): ?User
    {
        $authentication = $this->sessionAuthentication($sessionToken);
        return $authentication ? $authentication['user'] : null;
    }

    public function sessionAuthentication(string $sessionToken): ?array
    {
        if ($sessionToken === '') {
            return null;
        }

        $session = Session::find()
            ->where([
                'token_hash' => hash('sha256', $sessionToken),
                'revoked_at' => null,
            ])
            ->andWhere(['>', 'expires_at', new Expression('now()')])
            ->one();

        if (!$session) {
            return null;
        }
        $user = User::findOne(['id' => $session->user_id, 'status' => User::STATUS_ACTIVE]);

        if (!$user || ($this->mfa->required($user) && !$session->mfa_verified)) {
            return null;
        }
        $idle = (int)ApplicationRuntime::param('sessionIdleTtl');
        $absolute = (int)ApplicationRuntime::param('sessionTtl');
        if ((new AdminInvariantService())->userIsActiveAdmin($user->id)) {
            $idle = min($idle, 900);
            $absolute = min($absolute, 28800);
        }
        $updated = ApplicationRuntime::db()->createCommand(
            'UPDATE sessions SET last_seen_at = clock_timestamp()
             WHERE id = :id AND revoked_at IS NULL AND expires_at > clock_timestamp()
               AND last_seen_at > clock_timestamp() - make_interval(secs => :idle)
               AND created_at > clock_timestamp() - make_interval(secs => :absolute)',
            [':id' => $session->id, ':idle' => $idle, ':absolute' => $absolute]
        )->execute();
        if (!$updated) {
            return null;
        }
        return [
            'user' => $user,
            'session_id' => $session->id,
            'created_at' => $session->created_at,
            'auth_method' => $session->auth_method ?? $user->source,
            'mfa_verified' => (bool)$session->mfa_verified,
            'auth_time' => strtotime((string)$session->getAttribute('created_at')),
        ];
    }

    public function logout(string $sessionToken): void
    {
        if ($sessionToken === '') {
            return;
        }

        $transaction = ApplicationRuntime::db()->beginTransaction();
        try {
            $owner = Session::findOne(['token_hash' => hash('sha256', $sessionToken)]);
            if ($owner) {
                AccountCredentials::lock($owner->user_id);
            }
            $session = ApplicationRuntime::db()->createCommand(
                'SELECT id, user_id FROM sessions
                 WHERE token_hash = :token_hash AND revoked_at IS NULL
                 FOR UPDATE',
                [':token_hash' => hash('sha256', $sessionToken)]
            )->queryOne();
            if ($session) {
                Session::updateAll(['revoked_at' => new Expression('now()')], ['id' => $session['id'], 'revoked_at' => null]);
                AccountCredentials::revokeSessionGrants($session['id']);
                AuditService::record((string)$session['user_id'], 'logout', 'user', (string)$session['user_id']);
            }
            $transaction->commit();
        } catch (\Throwable $exception) {
            if ($transaction->isActive) {
                $transaction->rollBack();
            }
            throw $exception;
        }
    }

    public function listSessions(string $userId): array
    {
        $sessions = Session::find()
            ->select(['id', 'user_id', 'ip', 'user_agent', 'expires_at', 'created_at'])
            ->where(['user_id' => $userId, 'revoked_at' => null])
            ->andWhere(['>', 'expires_at', new Expression('now()')])
            ->andWhere(['>', 'last_seen_at', new Expression('clock_timestamp() - make_interval(secs => :idle)', [
                ':idle' => (int)ApplicationRuntime::param('sessionIdleTtl'),
            ])])
            ->orderBy(['created_at' => SORT_DESC])
            ->asArray()
            ->all();

        return array_map(static function (array $session): array {
            $session['expires_at'] = Rfc3339::format($session['expires_at']);
            $session['created_at'] = Rfc3339::format($session['created_at']);
            return $session;
        }, $sessions);
    }

    public function revokeSession(string $userId, string $sessionId): bool
    {
        $transaction = ApplicationRuntime::db()->beginTransaction();
        try {
            AccountCredentials::lock($userId);
            $updated = Session::updateAll(['revoked_at' => new Expression('now()')], [
                'id' => $sessionId,
                'user_id' => $userId,
                'revoked_at' => null,
            ]);
            if ($updated > 0) {
                AccountCredentials::revokeSessionGrants($sessionId);
                AuditService::record($userId, 'session_revoked', 'session', $sessionId);
            }
            $transaction->commit();
            return $updated > 0;
        } catch (\Throwable $exception) {
            if ($transaction->isActive) {
                $transaction->rollBack();
            }
            throw $exception;
        }
    }

    public function revokeAllSessions(User $user): void
    {
        $transaction = ApplicationRuntime::db()->beginTransaction();
        try {
            AccountCredentials::revoke($user);
            AuditService::record($user->id, 'sessions_revoked_all', 'user', $user->id);
            $transaction->commit();
        } catch (\Throwable $exception) {
            if ($transaction->isActive) {
                $transaction->rollBack();
            }
            throw $exception;
        }
    }

    public function randomToken(int $bytes = 32): string
    {
        return $this->random->token($bytes);
    }

    private function isLocked(string $username, string $ip): bool
    {
        if ($username === '') {
            return false;
        }

        $attempt = LoginAttempt::findOne(['username' => $username, 'ip' => $ip]);
        if (!$attempt || !$attempt->locked_until) {
            return false;
        }

        return strtotime($attempt->locked_until) > $this->clock->now()->getTimestamp();
    }

    private function recordFailure(string $username, string $ip): int
    {
        if ($username === '') {
            return 0;
        }

        // Один UPSERT не теряет инкременты при параллельных неуспешных входах.
        return (int)ApplicationRuntime::db()->createCommand(
            'INSERT INTO login_attempts(username, ip, attempts, locked_until, updated_at)
             VALUES (:username, :ip, 1, NULL, now())
             ON CONFLICT (username, ip) DO UPDATE SET
                 attempts = login_attempts.attempts + 1,
                 locked_until = CASE
                     WHEN login_attempts.attempts + 1 >= 5 THEN now() + make_interval(secs => LEAST(
                         900,
                         (60 * power(2, LEAST(4, login_attempts.attempts + 1 - 5)))::integer
                     ))
                     ELSE NULL
                 END,
                 updated_at = now()
             RETURNING attempts',
            [':username' => $username, ':ip' => $ip]
        )->queryScalar();
    }

    public function registerLoginFailure(string $username, string $ip): void
    {
        $transaction = ApplicationRuntime::db()->beginTransaction();
        try {
            AuditService::record(null, 'login_failed', 'user', $username, true);
            $attempts = $this->recordFailure($username, $ip);
            if ($attempts >= 5) {
                AuditService::record(null, 'login_locked', 'user', $username, true);
            }
            $transaction->commit();
        } catch (\Throwable $exception) {
            if ($transaction->isActive) {
                $transaction->rollBack();
            }
            throw $exception;
        }
    }

    private function resetFailures(string $username, string $ip): void
    {
        if ($username === '') {
            return;
        }

        LoginAttempt::deleteAll(['username' => $username, 'ip' => $ip]);
    }

    private function failure(string $code, string $message, int $status): ServiceResult
    {
        return ServiceResult::failure(new ServiceError($code, $message, $status));
    }
}
