<?php

use app\services\OAuthService;
use app\services\PasswordHasher;

if (getenv('SSO_ENV') !== 'test' || getenv('SSO_DATABASE_URL_FILE') !== '/trust/runtime') {
    exit(1);
}
require dirname(__DIR__, 2) . '/vendor/autoload.php';
require dirname(__DIR__, 2) . '/vendor/yiisoft/yii2/Yii.php';
new yii\console\Application(require dirname(__DIR__, 2) . '/config/console.php');
$db = Yii::$app->db;
if (!$db->createCommand(
    "SELECT current_user = 'sso_runtime'
       AND NOT has_schema_privilege('public', 'CREATE')
       AND NOT has_table_privilege('audit_logs', 'DELETE')
       AND NOT has_table_privilege('audit_logs', 'UPDATE')
       AND NOT has_table_privilege('installation', 'DELETE')
       AND (SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid())"
)->queryScalar()) {
    throw new RuntimeException('unexpected runtime grants or transport');
}
if (!$db->createCommand('SELECT EXISTS(SELECT FROM installation)')->queryScalar()) {
    $jobs = [];
    foreach (['one', 'two'] as $name) {
        $process = proc_open([PHP_BINARY, 'yii', 'operator/initialize', $name, $name . '@example.test'], [
            ['pipe', 'r'], ['pipe', 'w'], STDERR,
        ], $pipes);
        fwrite($pipes[0], bin2hex(random_bytes(24)) . "Aa1!\n");
        fclose($pipes[0]);
        $jobs[] = [$process, $pipes[1]];
    }
    $codes = [];
    foreach ($jobs as [$process, $output]) {
        stream_get_contents($output);
        fclose($output);
        $codes[] = proc_close($process);
    }
    sort($codes);
    if ($codes !== [0, 1] || (int)$db->createCommand('SELECT COUNT(*) FROM users')->queryScalar() !== 1) {
        throw new RuntimeException('bootstrap concurrency failed');
    }
}
$suffix = bin2hex(random_bytes(5));
$password = bin2hex(random_bytes(24)) . 'Aa1!';
$username = 'smoke-' . $suffix;
$db->createCommand()->insert('users', [
    'username' => $username, 'email' => $username . '@example.test',
    'password_hash' => PasswordHasher::hash($password), 'email_verified' => true,
])->execute();
$redirect = 'https://rp.example.test/callback';
$logout = 'https://rp.example.test/logout';
$client = (new OAuthService())->createClient([
    'client_id' => $username, 'name' => 'Smoke', 'type' => 'confidential',
    'redirect_uris' => [$redirect], 'post_logout_redirect_uris' => [$logout],
    'allowed_scopes' => ['openid', 'profile', 'email'], 'skip_consent' => true, 'enabled' => true,
]);
if (!$client->isSuccess()) {
    throw new RuntimeException('fixture client registration failed');
}
putenv('SSO_DEPLOYMENT_SMOKE_USERNAME=' . $username);
putenv('SSO_DEPLOYMENT_SMOKE_PASSWORD=' . $password);
putenv('SSO_DEPLOYMENT_SMOKE_CLIENT_ID=' . $username);
putenv('SSO_DEPLOYMENT_SMOKE_CLIENT_SECRET=' . $client->data['client_secret']);
putenv('SSO_DEPLOYMENT_SMOKE_REDIRECT_URI=' . $redirect);
putenv('SSO_DEPLOYMENT_SMOKE_LOGOUT_REDIRECT_URI=' . $logout);
require __DIR__ . '/deployment_authenticated_smoke.php';
