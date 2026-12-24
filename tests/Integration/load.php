<?php

use app\services\PasswordHasher;

if (getenv('SSO_ENV') !== 'test' || getenv('SSO_DATABASE_URL_FILE') !== '/trust/runtime') {
    exit(1);
}
require dirname(__DIR__, 2) . '/vendor/autoload.php';
require dirname(__DIR__, 2) . '/vendor/yiisoft/yii2/Yii.php';
new yii\console\Application(require dirname(__DIR__, 2) . '/config/console.php');

if (($argv[1] ?? '') === 'worker') {
    $samples = [];
    $context = stream_context_create([
        'http' => [
            'method' => 'POST', 'header' => 'Content-Type: application/json',
            'timeout' => 15, 'ignore_errors' => true, 'follow_location' => 0,
        ],
        'ssl' => ['cafile' => '/trust/https-proxy.crt', 'verify_peer' => true, 'verify_peer_name' => true],
    ]);
    for ($i = 0; $i < (int)$argv[2]; $i++) {
        $login = 'load-' . bin2hex(random_bytes(6));
        $password = bin2hex(random_bytes(24));
        Yii::$app->db->createCommand()->insert('users', [
            'username' => $login, 'email' => $login . '@example.test',
            'password_hash' => PasswordHasher::hash($password), 'email_verified' => true,
        ])->execute();
        foreach (['unknown', 'incorrect', 'success'] as $case) {
            $body = json_encode([
                'username' => $case === 'unknown' ? $login . '-missing' : $login,
                'password' => $case === 'success' ? $password : 'incorrect-password',
            ]);
            stream_context_set_option($context, 'http', 'content', $body);
            $start = hrtime(true);
            $response = file_get_contents('https://https-proxy:8443/api/v1/auth/login', false, $context);
            $samples[$case][] = (hrtime(true) - $start) / 1000000;
            $expected = $case === 'success' ? '200' : '401';
            if ($response === false || !preg_match('~^HTTP/\S+ ' . $expected . '\b~', $http_response_header[0])) {
                throw new RuntimeException('unexpected HTTP status during load run');
            }
        }
        $db = Yii::$app->db;
        $providerId = $db->createCommand(
            "INSERT INTO ldap_providers(name,host,bind_dn,bind_password,base_dn,enabled)
             VALUES (:name,'ldap.example.test','cn=admin','','dc=example,dc=test',false) RETURNING id",
            [':name' => $login]
        )->queryScalar();
        foreach (['unknown', 'blocked', 'external', 'active'] as $case) {
            if ($case === 'blocked') {
                $db->createCommand()->update('users', ['status' => 'blocked'], ['username' => $login])->execute();
            } elseif ($case === 'external') {
                $db->createCommand()->update('users', [
                    'status' => 'active', 'password_hash' => null, 'source' => 'ldap',
                    'ldap_provider_id' => $providerId, 'ldap_dn' => 'uid=fixture,dc=example,dc=test',
                ], ['username' => $login])->execute();
            } elseif ($case === 'active') {
                $db->createCommand()->update('users', [
                    'password_hash' => PasswordHasher::hash($password), 'source' => 'local',
                    'ldap_provider_id' => null, 'ldap_dn' => null,
                ], ['username' => $login])->execute();
            }
            $body = json_encode(['login' => $case === 'unknown' ? $login . '-missing' : $login]);
            stream_context_set_option($context, 'http', 'content', $body);
            $start = hrtime(true);
            $response = file_get_contents('https://https-proxy:8443/api/v1/auth/password/forgot', false, $context);
            $samples['forgot_' . $case][] = (hrtime(true) - $start) / 1000000;
            if ($response === false || json_decode($response, true) !== ['status' => 'ok']) {
                throw new RuntimeException('unexpected recovery response');
            }
        }
    }
    echo json_encode($samples, JSON_THROW_ON_ERROR);
    exit;
}

$workers = max(1, min(16, (int)($argv[1] ?? 2)));
$iterations = max(1, min(10000, (int)($argv[2] ?? 5)));
$jobs = [];
$start = hrtime(true);
for ($i = 0; $i < $workers; $i++) {
    $process = proc_open([PHP_BINARY, __FILE__, 'worker', (string)$iterations], [
        STDIN, ['pipe', 'w'], STDERR,
    ], $pipes);
    $jobs[] = [$process, $pipes[1]];
}
$samples = [];
foreach ($jobs as [$process, $pipe]) {
    $results = json_decode(stream_get_contents($pipe), true, 8, JSON_THROW_ON_ERROR);
    fclose($pipe);
    if (proc_close($process) !== 0) {
        exit(1);
    }
    foreach ($results as $name => $values) {
        $samples[$name] = array_merge($samples[$name] ?? [], $values);
    }
}
foreach ($samples as $name => $values) {
    sort($values);
    $count = count($values);
    printf(
        "%s n=%d p50=%.1fms p95=%.1fms p99=%.1fms\n",
        $name,
        $count,
        $values[(int)ceil($count * 0.50) - 1],
        $values[(int)ceil($count * 0.95) - 1],
        $values[(int)ceil($count * 0.99) - 1]
    );
}
printf("workers=%d elapsed=%.2fs\n", $workers, (hrtime(true) - $start) / 1000000000);
