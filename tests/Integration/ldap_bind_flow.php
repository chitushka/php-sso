<?php

defined('YII_DEBUG') or define('YII_DEBUG', true);
defined('YII_ENV') or define('YII_ENV', 'test');

require __DIR__ . '/../../vendor/autoload.php';
require __DIR__ . '/../../vendor/yiisoft/yii2/Yii.php';

new yii\console\Application(require __DIR__ . '/../../config/console.php');

use app\services\LdapService;

$required = [
    'SSO_TEST_LDAP_HOST',
    'SSO_TEST_LDAP_BIND_DN',
    'SSO_TEST_LDAP_BIND_PASSWORD',
    'SSO_TEST_LDAP_BASE_DN',
    'SSO_TEST_LDAP_LOGIN',
    'SSO_TEST_LDAP_PASSWORD',
];

foreach ($required as $name) {
    if ((string)getenv($name) === '') {
        echo "LDAP bind flow skipped: {$name} is not set\n";
        exit(0);
    }
}

$db = Yii::$app->db;
$suffix = strtolower(bin2hex(random_bytes(4)));
$providerId = null;
$groupId = null;
$createdUserId = null;
$failure = null;
$previousEnabledProviderIds = $db->createCommand(
    'SELECT id FROM ldap_providers WHERE enabled = TRUE'
)->queryColumn();

if (!empty($previousEnabledProviderIds)) {
    $db->createCommand()->update(
        'ldap_providers',
        ['enabled' => false],
        ['id' => $previousEnabledProviderIds]
    )->execute();
}

function failTest(string $message): void
{
    throw new RuntimeException($message);
}

function assertTrue($condition, string $message): void
{
    if (!$condition) {
        failTest($message);
    }
}

function envBool(string $name): bool
{
    return filter_var(getenv($name) ?: false, FILTER_VALIDATE_BOOLEAN);
}

$service = new LdapService();

try {
    $provider = $service->createProvider([
        'name' => 'Integration LDAP ' . $suffix,
        'host' => (string)getenv('SSO_TEST_LDAP_HOST'),
        'port' => (int)(getenv('SSO_TEST_LDAP_PORT') ?: 389),
        'use_tls' => envBool('SSO_TEST_LDAP_USE_TLS'),
        'start_tls' => envBool('SSO_TEST_LDAP_START_TLS'),
        'bind_dn' => (string)getenv('SSO_TEST_LDAP_BIND_DN'),
        'bind_password' => (string)getenv('SSO_TEST_LDAP_BIND_PASSWORD'),
        'base_dn' => (string)getenv('SSO_TEST_LDAP_BASE_DN'),
        'user_filter' => getenv('SSO_TEST_LDAP_USER_FILTER') ?: '(uid={login})',
        'username_attribute' => getenv('SSO_TEST_LDAP_USERNAME_ATTRIBUTE') ?: 'uid',
        'email_attribute' => getenv('SSO_TEST_LDAP_EMAIL_ATTRIBUTE') ?: 'mail',
        'display_name_attribute' => getenv('SSO_TEST_LDAP_DISPLAY_NAME_ATTRIBUTE') ?: 'cn',
        'group_attribute' => getenv('SSO_TEST_LDAP_GROUP_ATTRIBUTE') ?: 'memberOf',
        'enabled' => true,
    ], null);
    assertTrue($provider['status'] === 201, 'LDAP provider must be created');
    $providerId = $provider['data']['id'];
    assertTrue(!array_key_exists('bind_password', $provider['data']), 'LDAP provider response must hide bind_password');

    $bind = [
        'host' => (string)getenv('SSO_TEST_LDAP_HOST'),
        'port' => (int)(getenv('SSO_TEST_LDAP_PORT') ?: 389),
        'use_tls' => envBool('SSO_TEST_LDAP_USE_TLS'),
        'start_tls' => envBool('SSO_TEST_LDAP_START_TLS'),
        'bind_dn' => (string)getenv('SSO_TEST_LDAP_BIND_DN'),
        'bind_password' => (string)getenv('SSO_TEST_LDAP_BIND_PASSWORD'),
    ];
    $test = $service->test($bind);
    if ($bind['host'] === 'ldap-test' && $bind['start_tls']) {
        assertTrue(!$service->test(['start_tls' => false] + $bind)->isSuccess(), 'no downgrade');
        assertTrue(!$service->test(['host' => 'wrong-ldap-name'] + $bind)->isSuccess(), 'wrong hostname');
        $trusted = Yii::$app->params['ldapCaCertificate'];
        Yii::$app->params['ldapCaCertificate'] = '/etc/ssl/certs/ca-certificates.crt';
        try {
            assertTrue(!$service->test($bind)->isSuccess(), 'untrusted LDAP CA');
        } finally {
            Yii::$app->params['ldapCaCertificate'] = $trusted;
        }
    }
    assertTrue($test->isSuccess(), 'LDAP service bind must succeed: ' . ($test->error->message ?? ''));

    $ldapGroup = (string)getenv('SSO_TEST_LDAP_GROUP_DN');
    if ($ldapGroup !== '') {
        $groupId = $db->createCommand(
            "INSERT INTO groups(code,name,description) VALUES (:code,'Integration LDAP Group','') RETURNING id",
            [':code' => 'integration_ldap_' . $suffix]
        )->queryScalar();

        $mapping = $service->createGroupMapping($providerId, [
            'ldap_group' => $ldapGroup,
            'group_id' => $groupId,
        ], null);
        assertTrue($mapping['status'] === 201, 'LDAP group mapping must be created');
    }

    $started = microtime(true);
    $user = $service->authenticate(
        (string)getenv('SSO_TEST_LDAP_LOGIN'),
        (string)getenv('SSO_TEST_LDAP_PASSWORD')
    );
    assertTrue($user !== null, 'LDAP search + user bind must authenticate test user');
    $createdUserId = $user->id;
    if ($bind['host'] === 'ldap-test') {
        assertTrue(microtime(true) - $started < 2 * Yii::$app->params['ldapNetworkTimeout'], 'LDAP time budget');
    }
    assertTrue($user->source === 'ldap', 'LDAP user must have ldap source');
    assertTrue($user->ldap_provider_id === $providerId, 'LDAP user must reference test provider');

    if ($groupId !== null) {
        $groupLinked = (int)$db->createCommand(
            "SELECT COUNT(*) FROM user_groups WHERE user_id = :user_id AND group_id = :group_id AND source = 'ldap'",
            [':user_id' => $createdUserId, ':group_id' => $groupId]
        )->queryScalar();
        assertTrue($groupLinked === 1, 'LDAP mapped group must be linked to user');
    }

    $audit = (int)$db->createCommand(
        "SELECT COUNT(*) FROM audit_logs WHERE actor_user_id = :user_id AND action = 'ldap_login_success'",
        [':user_id' => $createdUserId]
    )->queryScalar();
    assertTrue($audit === 1, 'LDAP login success must be audited');
    if ($groupId && $bind['host'] === 'ldap-test') {
        $login = (string)getenv('SSO_TEST_LDAP_LOGIN');
        $password = (string)getenv('SSO_TEST_LDAP_PASSWORD');
        $workers = [];
        foreach ([1, 2] as $index) {
            $job = proc_open([PHP_BINARY, dirname(__DIR__) . '/Fixtures/auth_race_worker.php', 'ldap', '0'], [
                ['pipe', 'r'], ['pipe', 'w'], STDERR,
            ], $pipes);
            fclose($pipes[0]);
            $workers[] = [$job, $pipes[1]];
        }
        foreach ($workers as [$job, $output]) {
            $identity = trim(stream_get_contents($output));
            fclose($output);
            assertTrue(proc_close($job) === 0 && $identity === $createdUserId, 'parallel LDAP identity');
        }
        $db->createCommand()->delete('ldap_group_mappings', ['provider_id' => $providerId])->execute();
        $transaction = $db->beginTransaction();
        try {
            $db->createCommand(
                "ALTER TABLE audit_logs ADD CONSTRAINT fixture_ldap_failure
                 CHECK (action <> 'ldap_login_success') NOT VALID"
            )->execute();
            assertTrue(!$service->authenticate($login, $password), 'mandatory audit failure must deny login');
            assertTrue((bool)$db->createCommand(
                "SELECT EXISTS(SELECT FROM user_groups WHERE user_id = :id AND source = 'ldap')",
                [':id' => $createdUserId]
            )->queryScalar(), 'membership deletion must roll back');
        } finally {
            $transaction->rollBack();
        }
        assertTrue($service->authenticate($login, $password)->id === $createdUserId, 'stable identity');
        assertTrue(!(bool)$db->createCommand(
            "SELECT EXISTS(SELECT FROM user_groups WHERE user_id = :id AND source = 'ldap')",
            [':id' => $createdUserId]
        )->queryScalar(), 'removed mapping must remove LDAP membership');
        $db->createCommand()->insert('user_groups', [
            'user_id' => $createdUserId, 'group_id' => $groupId, 'source' => 'manual',
        ])->execute();
        $db->createCommand()->update('users', [
            'username' => 'previous-' . $suffix, 'ldap_dn' => 'uid=previous,dc=example,dc=org',
            'email' => 'previous-' . $suffix . '@example.test', 'email_verified' => true,
        ], ['id' => $createdUserId])->execute();
        $renamed = $service->authenticate($login, $password);
        assertTrue($renamed && $renamed->id === $createdUserId && !$renamed->email_verified, 'LDAP rename');
        assertTrue((bool)$db->createCommand(
            "SELECT EXISTS(SELECT FROM user_groups WHERE user_id = :id AND source = 'manual')",
            [':id' => $createdUserId]
        )->queryScalar(), 'manual membership must survive');
        $db->createCommand()->update('users', ['status' => 'blocked'], ['id' => $createdUserId])->execute();
        assertTrue(!$service->authenticate($login, $password), 'blocked LDAP user');
    }

} catch (Throwable $exception) {
    $failure = $exception;
} finally {
    if ($createdUserId !== null) {
        $db->createCommand()->delete('user_groups', ['user_id' => $createdUserId, 'source' => 'ldap'])->execute();
        $db->createCommand()->delete('audit_logs', ['or', ['actor_user_id' => $createdUserId], ['target_id' => $createdUserId]])->execute();
        $db->createCommand()->delete('users', ['id' => $createdUserId, 'ldap_provider_id' => $providerId])->execute();
    }
    if ($providerId !== null) {
        $db->createCommand()->delete('ldap_group_mappings', ['provider_id' => $providerId])->execute();
        $db->createCommand()->delete('audit_logs', ['target_type' => 'ldap_provider', 'target_id' => $providerId])->execute();
        $db->createCommand()->delete('ldap_providers', ['id' => $providerId])->execute();
    }
    if ($groupId !== null) {
        $db->createCommand()->delete('groups', ['id' => $groupId])->execute();
    }
    if (!empty($previousEnabledProviderIds)) {
        $db->createCommand()->update(
            'ldap_providers',
            ['enabled' => true],
            ['id' => $previousEnabledProviderIds]
        )->execute();
    }
}

if ($failure !== null) {
    fwrite(STDERR, 'FAIL: ' . $failure->getMessage() . "\n");
    exit(1);
}

echo "LDAP bind flow passed\n";
