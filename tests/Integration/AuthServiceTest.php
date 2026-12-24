<?php

namespace tests\Integration;

require_once __DIR__ . '/ConcurrentProcessTrait.php';

use app\models\User;
use app\services\AuthService;
use app\services\JwtService;
use app\services\MfaService;
use PHPUnit\Framework\TestCase;
use Yii;
use yii\console\Application;
use yii\web\Request;

class AuthServiceTest extends TestCase
{
    use ConcurrentProcessTrait;
    private string $username;
    private string $email;
    private ?string $userId = null;
    private string $ip = '203.0.113.44';

    protected function setUp(): void
    {
        parent::setUp();

        if (Yii::$app !== null && !Yii::$app instanceof Application) {
            Yii::$app = null;
        }
        if (Yii::$app === null) {
            new Application(require dirname(__DIR__, 2) . '/config/console.php');
        }
        Yii::$app->params = array_merge(require dirname(__DIR__, 2) . '/config/params.php', Yii::$app->params);

        $suffix = bin2hex(random_bytes(4));
        $this->username = 'phpunit_auth_' . $suffix;
        $this->email = $this->username . '@example.test';
        $this->userId = Yii::$app->db->createCommand(
            "INSERT INTO users(username,email,password_hash,status,source,email_verified)
             VALUES (:username,:email,:password_hash,'active','local',true)
             RETURNING id",
            [
                ':username' => $this->username,
                ':email' => $this->email,
                ':password_hash' => password_hash('correct-password-123', PASSWORD_DEFAULT),
            ]
        )->queryScalar();
    }

    protected function tearDown(): void
    {
        if ($this->userId !== null) {
            Yii::$app->db->createCommand()->delete('sessions', ['user_id' => $this->userId])->execute();
            Yii::$app->db->createCommand()->delete('audit_logs', ['or', ['actor_user_id' => $this->userId], ['target_id' => $this->userId]])->execute();
            Yii::$app->db->createCommand()->delete('audit_logs', ['target_id' => $this->username])->execute();
            Yii::$app->db->createCommand()->delete('users', ['id' => $this->userId])->execute();
        }
        Yii::$app->db->createCommand()->delete('login_attempts', ['username' => $this->username])->execute();

        parent::tearDown();
    }

    public function testLoginIssuesSessionJwtAndLogoutRevokesSession(): void
    {
        $service = new AuthService();
        $request = $this->request();

        $failed = $service->login([
            'username' => $this->username,
            'password' => 'wrong-password',
        ], $request);
        $this->assertFalse($failed->isSuccess());
        $this->assertSame(401, $failed['status']);
        $this->assertSame(1, $this->loginAttemptCount());

        $login = $service->login([
            'username' => $this->username,
            'password' => 'correct-password-123',
        ], $request);

        $this->assertTrue($login->isSuccess());
        $this->assertArrayNotHasKey('token_type', $login['data']);
        $this->assertArrayNotHasKey('expires_in', $login['data']);
        $this->assertArrayNotHasKey('session_token', $login['data']);
        $this->assertSame($login->metadata['csrf_cookie']->value, $login['data']['csrf_token']);
        $this->assertTrue($login->metadata['cookie']->httpOnly);
        $this->assertFalse($login->metadata['csrf_cookie']->httpOnly);
        $this->assertNotFalse(strtotime($login['data']['access_token_expires_at']));
        $this->assertNotFalse(strtotime($login['data']['session_expires_at']));
        $this->assertSame($this->userId, $login['data']['user']['id']);
        $this->assertInstanceOf(\stdClass::class, $login['data']['user']['attributes']);
        $this->assertArrayNotHasKey('ldap_provider_id', $login['data']['user']);
        $this->assertArrayNotHasKey('ldap_dn', $login['data']['user']);
        $this->assertArrayNotHasKey('last_login_at', $login['data']['user']);
        $this->assertMatchesRegularExpression(
            '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/',
            $login['data']['user']['created_at']
        );
        $this->assertMatchesRegularExpression(
            '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/',
            $login['data']['user']['updated_at']
        );
        $this->assertSame(0, $this->loginAttemptCount());

        $sessionToken = $login->metadata['cookie']->value;
        $this->assertSame($this->userId, $service->userBySession($sessionToken)->id);
        $this->assertSame(1, $this->activeSessionCount());
        $originalAuthenticationTime = time() - 600;
        Yii::$app->db->createCommand()->update(
            'sessions',
            ['created_at' => gmdate('Y-m-d H:i:sP', $originalAuthenticationTime)],
            ['token_hash' => hash('sha256', $sessionToken)]
        )->execute();
        $sessionAuthentication = $service->sessionAuthentication($sessionToken);
        $this->assertSame($this->userId, $sessionAuthentication['user']->id);
        $this->assertSame($originalAuthenticationTime, $sessionAuthentication['auth_time']);

        $jwtRequest = $this->request();
        $jwtRequest->headers->set('Authorization', 'Bearer ' . $login['data']['access_token']);
        $this->assertSame($this->userId, $service->currentUser($jwtRequest)->id);
        $claims = $service->currentClaims($jwtRequest);
        $this->assertSame($this->username, $claims['username']);
        $this->assertSame($this->email, $claims['email']);
        $this->assertSame(User::SOURCE_LOCAL, $claims['source']);
        $this->assertSame(Yii::$app->params['issuer'], $claims['iss']);
        $this->assertSame(Yii::$app->params['apiAudience'], $claims['aud']);
        $this->assertSame(JwtService::PURPOSE_FIRST_PARTY, $claims['purpose']);
        $this->assertSame($claims['iat'], $claims['nbf']);
        $this->assertNotEmpty($claims['jti']);

        $this->assertSame(1, $this->auditCount('login_success'));

        $service->logout($sessionToken);
        $this->assertNull($service->userBySession($sessionToken));
        $this->assertSame(0, $this->activeSessionCount());

        $service->revokeAccessToken($jwtRequest);
        $this->assertNull($service->currentUser($jwtRequest));
        Yii::$app->db->createCommand()->delete('revoked_access_tokens', ['jti' => $claims['jti']])->execute();
    }

    public function testAuditFailureRollsBackSessionIssuance(): void
    {
        $function = 'reject_login_audit_' . bin2hex(random_bytes(4));
        $trigger = $function . '_trigger';
        $quotedUserId = Yii::$app->db->quoteValue($this->userId);

        Yii::$app->db->createCommand(
            "CREATE FUNCTION {$function}() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF NEW.action = 'login_success' AND NEW.target_id = {$quotedUserId} THEN
                     RAISE EXCEPTION 'forced audit failure';
                 END IF;
                 RETURN NEW;
             END
             $$"
        )->execute();
        Yii::$app->db->createCommand(
            "CREATE TRIGGER {$trigger} BEFORE INSERT ON audit_logs
             FOR EACH ROW EXECUTE FUNCTION {$function}()"
        )->execute();

        try {
            $result = (new AuthService())->login([
                'username' => $this->username,
                'password' => 'correct-password-123',
            ], $this->request());

            $this->assertFalse($result->isSuccess());
            $this->assertSame(500, $result['status']);
            $this->assertSame(0, $this->activeSessionCount());
            $this->assertSame(0, $this->auditCount('login_success'));
        } finally {
            Yii::$app->db->createCommand("DROP TRIGGER IF EXISTS {$trigger} ON audit_logs")->execute();
            Yii::$app->db->createCommand("DROP FUNCTION IF EXISTS {$function}()")->execute();
        }
    }

    public function testConcurrentLoginFailuresDoNotLoseAttempts(): void
    {
        $workers = [];
        $workerCount = 12;
        $script = dirname(__DIR__) . '/Fixtures/login_failure_worker.php';
        $descriptorSpec = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];

        for ($index = 0; $index < $workerCount; $index++) {
            $process = proc_open([PHP_BINARY, $script, $this->username, $this->ip], $descriptorSpec, $pipes);
            $this->assertIsResource($process);
            fclose($pipes[0]);
            $workers[] = [$process, $pipes[1], $pipes[2]];
        }

        foreach ($workers as [$process, $stdout, $stderr]) {
            $output = stream_get_contents($stdout) . stream_get_contents($stderr);
            fclose($stdout);
            fclose($stderr);
            $this->assertSame(0, proc_close($process), $output);
        }

        $this->assertSame($workerCount, $this->loginAttemptValue());
        $this->assertSame($workerCount - 4, $this->auditCountByTarget('login_locked', $this->username));
    }

    public function testSessionManagementListsOnlyActiveSessionsAndRevokesOwnedSessions(): void
    {
        $service = new AuthService();
        $request = $this->request();
        $login = $service->login([
            'username' => $this->username,
            'password' => 'correct-password-123',
        ], $request);

        $activeSessionId = (string)Yii::$app->db->createCommand(
            'SELECT id FROM sessions WHERE user_id = :user_id AND revoked_at IS NULL',
            [':user_id' => $this->userId]
        )->queryScalar();
        $expiredSessionId = (string)Yii::$app->db->createCommand(
            "INSERT INTO sessions(user_id, token_hash, ip, user_agent, expires_at)
             VALUES (:user_id, :token_hash, :ip, 'expired test session', now() - interval '1 minute')
             RETURNING id",
            [
                ':user_id' => $this->userId,
                ':token_hash' => hash('sha256', 'expired-' . $this->username),
                ':ip' => $this->ip,
            ]
        )->queryScalar();
        Yii::$app->db->createCommand(
            "INSERT INTO sessions(user_id, token_hash, ip, user_agent, expires_at, revoked_at)
             VALUES (:user_id, :token_hash, :ip, 'revoked test session', now() + interval '1 hour', now())",
            [
                ':user_id' => $this->userId,
                ':token_hash' => hash('sha256', 'revoked-' . $this->username),
                ':ip' => $this->ip,
            ]
        )->execute();

        $sessions = $service->listSessions($this->userId);
        $this->assertCount(1, $sessions);
        $this->assertSame($activeSessionId, $sessions[0]['id']);
        $this->assertSame($this->userId, $sessions[0]['user_id']);
        $this->assertArrayNotHasKey('token_hash', $sessions[0]);
        $this->assertArrayNotHasKey('revoked_at', $sessions[0]);
        $this->assertMatchesRegularExpression(
            '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/',
            $sessions[0]['expires_at']
        );
        $this->assertMatchesRegularExpression(
            '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/',
            $sessions[0]['created_at']
        );

        $this->assertTrue($service->revokeSession($this->userId, $expiredSessionId));
        $this->assertTrue($service->revokeSession($this->userId, $activeSessionId));
        $this->assertSame([], $service->listSessions($this->userId));
        $this->assertNull($service->userBySession($login->metadata['cookie']->value));
    }

    public function testJwtVerificationRejectsInvalidRegisteredClaimsAndEncoding(): void
    {
        $jwt = new JwtService();
        $valid = $jwt->issue($this->userId, ['username' => $this->username], 60);
        $parts = explode('.', $valid);
        $forgedAlgorithm = $this->signedToken(
            ['typ' => 'JWT', 'alg' => 'RS256'],
            json_decode(JwtService::base64urlDecode($parts[1]), true)
        );

        $this->assertNull($jwt->verify($forgedAlgorithm));
        $this->assertNull($jwt->verify($jwt->issue($this->userId, [], 0)));
        $this->assertNull($jwt->verify($this->signedToken(
            ['typ' => 'JWT', 'alg' => 'HS256'],
            array_merge($this->accessClaims(), ['exp' => 'tomorrow'])
        )));
        $this->assertNull($jwt->verify($this->signedToken(
            ['typ' => 'JWT', 'alg' => 'HS256'],
            array_merge($this->accessClaims(), ['nbf' => time() + 61, 'exp' => time() + 120])
        )));
        $this->assertNull($jwt->verify($this->signedToken(
            ['typ' => 'JWT', 'alg' => 'HS256'],
            array_merge($this->accessClaims(), ['nbf' => 'now'])
        )));
        $this->assertNull($jwt->verify($this->signedToken(
            ['typ' => 'JWT', 'alg' => 'HS256'],
            array_merge($this->accessClaims(), ['iat' => time() + 61, 'nbf' => time() + 61])
        )));
        $this->assertNull($jwt->verify($this->signedToken(
            ['typ' => 'JWT', 'alg' => 'HS256'],
            array_merge($this->accessClaims(), ['exp' => time() + Yii::$app->params['accessTokenTtl'] + 1])
        )));
        $this->assertNotNull($jwt->verify($this->signedToken(
            ['typ' => 'JWT', 'alg' => 'HS256'],
            array_merge($this->accessClaims(), ['nbf' => time() - 1, 'exp' => time() + 120])
        )));

        $paddedHeader = $parts[0] . '=';
        $paddedSignature = JwtService::base64url(hash_hmac(
            'sha256',
            $paddedHeader . '.' . $parts[1],
            Yii::$app->params['jwtSecret'],
            true
        ));
        $this->assertNull($jwt->verify($paddedHeader . '.' . $parts[1] . '.' . $paddedSignature));
    }

    public function testOAuthScopesRestrictAdministrativePermissions(): void
    {
        $service = new AuthService();
        $firstParty = ['sub' => $this->userId, 'purpose' => JwtService::PURPOSE_FIRST_PARTY];
        $oauth = [
            'sub' => $this->userId,
            'purpose' => JwtService::PURPOSE_OAUTH_USER,
            'client_id' => 'scope-test-client',
            'scope' => 'openid profile users:read',
        ];

        $this->assertTrue($service->tokenAllowsPermission($firstParty, 'users', 'delete'));
        $this->assertTrue($service->tokenAllowsPermission($oauth, 'users', 'read'));
        $this->assertFalse($service->tokenAllowsPermission($oauth, 'users', 'delete'));
        $this->assertFalse($service->tokenAllowsPermission($oauth, 'roles', 'read'));
        $this->assertFalse($service->tokenAllowsPermission(['sub' => $this->userId], 'users', 'read'));
    }

    public function testAuthenticationRejectsWrongProfilesDisabledPrincipalsAndRotatedKey(): void
    {
        $service = new AuthService();
        foreach ([
            ['iss' => 'https://wrong-issuer.example'],
            ['aud' => 'https://wrong-audience.example/api'],
            ['purpose' => 'id_token'],
            ['purpose' => JwtService::PURPOSE_FIRST_PARTY, 'client_id' => 'unexpected-client'],
        ] as $override) {
            $request = $this->request();
            $request->headers->set('Authorization', 'Bearer ' . $this->signedToken(
                ['typ' => 'JWT', 'alg' => 'HS256'],
                array_merge($this->accessClaims(), $override)
            ));
            $this->assertNull($service->currentUser($request));
        }

        $validRequest = $this->request();
        $validRequest->headers->set('Authorization', 'Bearer ' . $this->signedToken(
            ['typ' => 'JWT', 'alg' => 'HS256'],
            $this->accessClaims()
        ));
        $this->assertSame($this->userId, $service->currentUser($validRequest)->id);

        Yii::$app->db->createCommand()->update(
            'users',
            ['status' => User::STATUS_BLOCKED],
            ['id' => $this->userId]
        )->execute();
        $this->assertNull($service->currentUser($validRequest));
        Yii::$app->db->createCommand()->update(
            'users',
            ['status' => User::STATUS_ACTIVE],
            ['id' => $this->userId]
        )->execute();

        $originalSecret = Yii::$app->params['jwtSecret'];
        Yii::$app->params['jwtSecret'] = 'rotated-test-jwt-secret-at-least-32-characters';
        try {
            $this->assertNull((new AuthService())->currentUser($validRequest));
        } finally {
            Yii::$app->params['jwtSecret'] = $originalSecret;
        }
    }

    public function testConcurrentSetupCannotEraseEnabledFactor(): void
    {
        $service = new MfaService();
        $secret = $service->setup(User::findOne($this->userId))['secret'];
        $results = $this->runConcurrentWorkers([
            ['mfa-enable', $this->userId, $secret, $this->totpCode($secret)],
            ['mfa-setup', $this->userId],
        ]);
        $user = User::findOne($this->userId);
        if ($results[0] === '200') {
            $this->assertSame('rejected', $results[1]);
            $this->assertTrue((bool)$user->mfa_enabled);
        } else {
            $this->assertSame(['409', 'setup'], $results);
            $this->assertFalse((bool)$user->mfa_enabled);
        }
    }

    public function testAdministratorEnrollmentAndFederatedChallenge(): void
    {
        $old = Yii::$app->params['adminMfa'];
        Yii::$app->params['adminMfa'] = true;
        try {
            $auth = new AuthService();
            $request = $this->request();
            $credentials = ['username' => $this->username, 'password' => 'correct-password-123'];
            $before = $auth->login($credentials, $request);
            Yii::$app->db->createCommand(
                "INSERT INTO user_roles(user_id, role_id) SELECT :id, id FROM roles WHERE code = 'admin'",
                [':id' => $this->userId]
            )->execute();
            $this->assertNull($auth->userBySession($before->metadata['cookie']->value));
            $login = $auth->login($credentials, $request);
            $this->assertArrayNotHasKey('cookie', $login->metadata);
            $this->assertArrayNotHasKey('access_token', $login->data);
            $stale = User::findOne($this->userId);
            $payload = [
                'mfa_token' => $login->data['mfa_token'],
                'code' => $this->totpCode($login->data['enrollment']['secret']),
            ];
            $enabled = $auth->verifyMfaLogin($payload, $request);
            $this->assertSame(200, $enabled->status);
            $this->assertCount(8, $enabled->data['recovery_codes']);
            $this->assertSame(401, $auth->verifyMfaLogin($payload, $request)->status);
            $broker = $auth->issueFederatedLogin(User::findOne($this->userId), $request);
            $this->assertTrue($broker->data['mfa_required']);
            $this->assertArrayNotHasKey('cookie', $broker->metadata);
            try {
                (new MfaService())->setup($stale);
                $this->fail('stale enrollment accepted');
            } catch (\DomainException $exception) {
                $this->assertTrue((bool)User::findOne($this->userId)->mfa_enabled);
            }
            $operator = new \app\commands\OperatorController('operator', Yii::$app);
            $this->assertSame(0, $operator->actionResetFactor($this->username));
            $this->assertNull($auth->userBySession($enabled->metadata['cookie']->value));
            $this->assertSame(401, $auth->verifyMfaLogin([
                'mfa_token' => $broker->data['mfa_token'], 'code' => $enabled->data['recovery_codes'][0],
            ], $request)->status);
            $this->assertArrayHasKey('enrollment', $auth->login($credentials, $request)->data);
            $this->assertSame(1, $operator->actionResetFactor($this->username));
            $this->assertSame(1, (int)Yii::$app->db->createCommand(
                "SELECT COUNT(*) FROM audit_logs WHERE action = 'operator_factor_recovery' AND target_id = :id",
                [':id' => $this->userId]
            )->queryScalar());

        } finally {
            Yii::$app->params['adminMfa'] = $old;
        }
    }

    public function testMfaVerificationDistinguishesTokenCodeAndLockout(): void
    {
        $mfa = new MfaService();
        $user = User::findOne(['id' => $this->userId]);
        $setup = $mfa->setup($user);
        $enabled = $mfa->enable(
            User::findOne(['id' => $this->userId]),
            $setup['secret'],
            $this->totpCode($setup['secret'])
        );
        $recoveryCode = $enabled['data']['recovery_codes'][0];
        $challenge = $mfa->createLoginChallenge(User::findOne(['id' => $this->userId]));

        $service = new AuthService();
        $request = $this->request();
        $invalidToken = $service->verifyMfaLogin([
            'mfa_token' => 'unknown-token',
            'code' => $recoveryCode,
        ], $request);
        $this->assertSame(401, $invalidToken['status']);
        $this->assertSame('invalid mfa token', $invalidToken->error->message);
        $this->assertSame(0, $this->loginAttemptCount());

        for ($attempt = 0; $attempt < 5; $attempt++) {
            $invalidCode = $service->verifyMfaLogin([
                'mfa_token' => $challenge['mfa_token'],
                'code' => 'not-a-code',
            ], $request);
            $this->assertSame(401, $invalidCode['status']);
            $this->assertSame('invalid code', $invalidCode->error->message);
        }
        $this->assertSame(1, $this->loginAttemptCount());

        $locked = $service->verifyMfaLogin([
            'mfa_token' => $challenge['mfa_token'],
            'code' => $recoveryCode,
        ], $request);
        $this->assertSame(429, $locked['status']);
        $this->assertSame('too many failed attempts, try again later', $locked->error->message);

        Yii::$app->db->createCommand()->delete('login_attempts', [
            'username' => $this->username,
            'ip' => $this->ip,
        ])->execute();
        $verified = $service->verifyMfaLogin([
            'mfa_token' => $challenge['mfa_token'],
            'code' => $recoveryCode,
        ], $request);
        $this->assertTrue($verified->isSuccess());
        $this->assertSame($this->userId, $verified['data']['user']['id']);
        $this->assertSame(0, $this->loginAttemptCount());
    }

    public function testAbandonedInflightLeaseExpires(): void
    {
        $db = Yii::$app->db;
        $metrics = new \app\services\MetricsService();
        $transaction = $db->beginTransaction();
        try {
            $db->createCommand("DELETE FROM metric_counters WHERE metric_key LIKE 'metrics:http_inflight:%'")->execute();
            $metrics->begin();
            $this->assertStringContainsString("sso_http_inflight 1\n", $metrics->expose());
            $db->createCommand(
                "UPDATE metric_counters SET updated_at = clock_timestamp() - interval '61 seconds'
                 WHERE metric_key LIKE 'metrics:http_inflight:%'"
            )->execute();
            $this->assertStringContainsString("sso_http_inflight 0\n", $metrics->expose());
        } finally {
            $transaction->rollBack();
        }
    }

    public function testRateLimitDoesNotExpireBeforeFullRefill(): void
    {
        $params = Yii::$app->params;
        Yii::$app->params['rateLimitPerMinute'] = 1;
        Yii::$app->params['rateLimitBurst'] = 10;
        $request = $this->request();
        $request->setRawBody(json_encode(['username' => $this->username]));
        $service = new \app\services\RateLimitService();
        $key = hash('sha256', 'auth/login|subject|' . $this->username);
        try {
            $this->assertTrue($service->check('auth/login', $request)['allowed']);
            $ttl = Yii::$app->db->createCommand(
                'SELECT extract(epoch FROM expires_at - clock_timestamp()) FROM rate_limit_buckets WHERE bucket_key = :key',
                [':key' => $key]
            )->queryScalar();
            $this->assertGreaterThan(590, (float)$ttl);
        } finally {
            Yii::$app->params = $params;
            Yii::$app->db->createCommand()->delete('rate_limit_buckets', [
                'bucket_key' => [$key, hash('sha256', 'auth/login|ip|' . $request->userIP)],
            ])->execute();
        }
    }

    public function testIdleSessionCannotBeRevived(): void
    {
        $auth = new AuthService();
        $login = $auth->login([
            'username' => $this->username, 'password' => 'correct-password-123',
        ], $this->request());
        $cookie = $login->metadata['cookie']->value;
        Yii::$app->db->createCommand(
            "UPDATE sessions SET last_seen_at = now() - interval '2 days' WHERE user_id = :id",
            [':id' => $this->userId]
        )->execute();
        $this->assertNull($auth->userBySession($cookie));
        $this->assertNull($auth->userBySession($cookie));
    }

    public function testRevokeAllRejectsOldJwtAndAllowsImmediateRelogin(): void
    {
        $service = new AuthService();
        $request = $this->request();
        $firstLogin = $service->login([
            'username' => $this->username,
            'password' => 'correct-password-123',
        ], $request);

        $service->revokeAllSessions(User::findOne(['id' => $this->userId]));
        $oldTokenRequest = $this->request();
        $oldTokenRequest->headers->set('Authorization', 'Bearer ' . $firstLogin['data']['access_token']);
        $this->assertNull($service->currentUser($oldTokenRequest));

        $secondLogin = $service->login([
            'username' => $this->username,
            'password' => 'correct-password-123',
        ], $this->request());
        $newTokenRequest = $this->request();
        $newTokenRequest->headers->set('Authorization', 'Bearer ' . $secondLogin['data']['access_token']);
        $this->assertSame($this->userId, $service->currentUser($newTokenRequest)->id);

        $claims = $service->currentClaims($newTokenRequest);
        $cutoff = User::findOne(['id' => $this->userId])->tokens_invalid_before;
        $this->assertSame($cutoff, $claims['credential_version']);
        $this->assertLessThanOrEqual(time(), $claims['iat']);
        $service->revokeAllSessions(User::findOne(['id' => $this->userId]));
        $this->assertNull($service->currentUser($newTokenRequest));
    }

    public function testConcurrentLogoutAndRevokeAllAreIdempotent(): void
    {
        $service = new AuthService();
        $first = $service->login([
            'username' => $this->username,
            'password' => 'correct-password-123',
        ], $this->request());
        $second = $service->login([
            'username' => $this->username,
            'password' => 'correct-password-123',
        ], $this->request());

        $logoutResults = $this->runConcurrentWorkers([
            ['logout', $first->metadata['cookie']->value],
            ['logout', $first->metadata['cookie']->value],
        ]);
        $this->assertSame(['success', 'success'], $logoutResults);
        $this->assertSame(1, $this->activeSessionCount());

        $revokeResults = $this->runConcurrentWorkers([
            ['revoke-all', $this->userId],
            ['revoke-all', $this->userId],
        ]);
        $this->assertSame(['success', 'success'], $revokeResults);
        $this->assertSame(0, $this->activeSessionCount());
        $this->assertNotNull(User::findOne(['id' => $this->userId])->tokens_invalid_before);
    }

    private function request(): Request
    {
        $_SERVER['REMOTE_ADDR'] = $this->ip;
        $request = new Request([
            'cookieValidationKey' => 'unit-test-cookie-validation-key',
            'scriptFile' => __FILE__,
            'scriptUrl' => '/index.php',
        ]);
        $request->headers->set('User-Agent', 'PHPUnit AuthServiceTest');

        return $request;
    }

    private function signedToken(array $header, array $payload): string
    {
        $encodedHeader = JwtService::base64url(json_encode($header));
        $encodedPayload = JwtService::base64url(json_encode($payload));
        $signature = JwtService::base64url(hash_hmac(
            'sha256',
            $encodedHeader . '.' . $encodedPayload,
            Yii::$app->params['jwtSecret'],
            true
        ));

        return $encodedHeader . '.' . $encodedPayload . '.' . $signature;
    }

    private function accessClaims(array $overrides = []): array
    {
        $now = time();
        return array_merge([
            'iss' => Yii::$app->params['issuer'],
            'aud' => Yii::$app->params['apiAudience'],
            'purpose' => JwtService::PURPOSE_FIRST_PARTY,
            'sub' => $this->userId,
            'jti' => JwtService::base64url(random_bytes(16)),
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + 120,
        ], $overrides);
    }

    private function totpCode(string $secret): string
    {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $bits = '';
        foreach (str_split(strtoupper($secret)) as $char) {
            $position = strpos($alphabet, $char);
            if ($position !== false) {
                $bits .= str_pad(decbin($position), 5, '0', STR_PAD_LEFT);
            }
        }

        $secretBytes = '';
        foreach (str_split($bits, 8) as $chunk) {
            if (strlen($chunk) === 8) {
                $secretBytes .= chr(bindec($chunk));
            }
        }

        $counter = (int)floor(time() / 30);
        $hash = hash_hmac('sha1', pack('N*', 0, $counter), $secretBytes, true);
        $offset = ord(substr($hash, -1)) & 0x0f;
        $value = unpack('N', substr($hash, $offset, 4))[1] & 0x7fffffff;

        return str_pad((string)($value % 1000000), 6, '0', STR_PAD_LEFT);
    }

    private function loginAttemptCount(): int
    {
        return (int)Yii::$app->db->createCommand(
            'SELECT COUNT(*) FROM login_attempts WHERE username = :username AND ip = :ip',
            [':username' => $this->username, ':ip' => $this->ip]
        )->queryScalar();
    }

    private function loginAttemptValue(): int
    {
        return (int)Yii::$app->db->createCommand(
            'SELECT attempts FROM login_attempts WHERE username = :username AND ip = :ip',
            [':username' => $this->username, ':ip' => $this->ip]
        )->queryScalar();
    }

    private function activeSessionCount(): int
    {
        return (int)Yii::$app->db->createCommand(
            'SELECT COUNT(*) FROM sessions WHERE user_id = :user_id AND revoked_at IS NULL',
            [':user_id' => $this->userId]
        )->queryScalar();
    }

    private function auditCount(string $action): int
    {
        return (int)Yii::$app->db->createCommand(
            'SELECT COUNT(*) FROM audit_logs WHERE actor_user_id = :user_id AND action = :action',
            [':user_id' => $this->userId, ':action' => $action]
        )->queryScalar();
    }

    private function auditCountByTarget(string $action, string $targetId): int
    {
        return (int)Yii::$app->db->createCommand(
            'SELECT COUNT(*) FROM audit_logs WHERE action = :action AND target_id = :target_id',
            [':action' => $action, ':target_id' => $targetId]
        )->queryScalar();
    }
}
