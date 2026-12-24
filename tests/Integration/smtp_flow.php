<?php

use app\services\AccountService;
use app\services\DeliveryOutbox;
use app\services\MailService;
use app\services\PasswordHasher;

if (getenv('SSO_ENV') !== 'test' || getenv('SSO_DB_NAME') !== 'sso_test') {
    exit(1);
}
require dirname(__DIR__, 2) . '/vendor/autoload.php';
require dirname(__DIR__, 2) . '/vendor/yiisoft/yii2/Yii.php';
new yii\console\Application(require dirname(__DIR__, 2) . '/config/console.php');
Yii::$app->params['smtpHost'] = '127.0.0.1';
Yii::$app->params['smtpFrom'] = 'sender@example.test';
Yii::$app->params['smtpStartTls'] = true;
Yii::$app->params['smtpCaCertificate'] = $argv[1];
if (($argv[2] ?? '') === 'worker') {
    Yii::$app->params['smtpPort'] = (int)$argv[3];
    $mail = new class extends MailService {
        public function send(string $to, string $subject, string $body): bool
        {
            if (parent::send($to, $subject, $body)) {
                // Проверяем восстановление после SMTP ACK до фиксации результата в БД.
                exit(73);
            }
            return false;
        }
    };
    (new DeliveryOutbox($mail))->processOne();
    exit(1);
}
$db = Yii::$app->db;
$login = 'smtp-' . bin2hex(random_bytes(6));
$db->createCommand()->insert('users', [
    'username' => $login, 'email' => $login . '@example.test',
    'password_hash' => PasswordHasher::hash(bin2hex(random_bytes(24))),
])->execute();
$server = proc_open([PHP_BINARY, dirname(__DIR__) . '/Fixtures/smtp.php', $argv[1], $argv[2]], [
    STDIN, ['pipe', 'w'], STDERR,
], $pipes);
$port = (int)explode(':', trim(fgets($pipes[1])))[1];
Yii::$app->params['smtpPort'] = $port;
try {
    (new AccountService())->forgotPassword($login);
    $outbox = new DeliveryOutbox();
    $outbox->processOne();
    $job = $db->createCommand(
        'SELECT id, attempts, outcome FROM delivery_outbox WHERE user_id = (SELECT id FROM users WHERE username = :name)',
        [':name' => $login]
    )->queryOne();
    if (!$job || $job['attempts'] != 1 || $job['outcome'] !== null) {
        throw new RuntimeException('temporary failure lost the job');
    }
    $retry = static function () use ($db, $job): void {
        $db->createCommand('UPDATE delivery_outbox SET available_at = now() WHERE id = :id', [
            ':id' => $job['id'],
        ])->execute();
    };
    $retry();
    $worker = proc_open([PHP_BINARY, __FILE__, $argv[1], 'worker', (string)$port], [STDIN, STDOUT, STDERR], $unused);
    if (proc_close($worker) !== 73) {
        throw new RuntimeException('worker did not stop after delivery');
    }
    $retry();
    $outbox->processOne();
    if (!$db->createCommand(
        "SELECT EXISTS(SELECT FROM delivery_outbox WHERE id = :id AND attempts = 3 AND outcome = 'delivered')",
        [':id' => $job['id']]
    )->queryScalar()) {
        throw new RuntimeException('delivery retry failed');
    }
    echo "SMTP STARTTLS, temporary failure and acknowledgement recovery passed\n";
} finally {
    fclose($pipes[1]);
    proc_terminate($server);
    proc_close($server);
    $db->createCommand()->delete('users', ['username' => $login])->execute();
}
