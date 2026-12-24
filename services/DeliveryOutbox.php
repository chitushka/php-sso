<?php

namespace app\services;

use app\models\OAuthClient;
use yii\db\Expression;

final class DeliveryOutbox
{
    private MailService $mail;
    private OutboundHttpService $http;

    public function __construct(?MailService $mail = null, ?OutboundHttpService $http = null)
    {
        $this->mail = $mail ?? new MailService();
        $this->http = $http ?? new OutboundHttpService();
    }

    public function canSend(string $userId, string $address): bool
    {
        $db = ApplicationRuntime::db();
        $recipient = hash('sha256', $address);
        $db->createCommand('SELECT pg_advisory_xact_lock(hashtextextended(:address, 0))', [
            ':address' => $recipient,
        ])->queryScalar();
        return (bool)$db->createCommand(
            "SELECT count(*) < 5 AND count(*) FILTER (WHERE created_at > now() - interval '1 minute') = 0
             FROM delivery_outbox WHERE kind = 'mail' AND created_at > now() - interval '1 hour'
               AND (user_id = :user OR recipient_hash = :recipient)",
            [':user' => $userId, ':recipient' => $recipient]
        )->queryScalar();
    }

    public function enqueue(string $kind, string $userId, array $data, ?string $tokenHash = null): void
    {
        ApplicationRuntime::db()->createCommand()->insert('delivery_outbox', [
            'kind' => $kind,
            'user_id' => $userId,
            'token_hash' => $tokenHash,
            'recipient_hash' => isset($data['to']) ? hash('sha256', $data['to']) : null,
            'payload' => (new CryptoService())->encrypt(json_encode($data, JSON_THROW_ON_ERROR)),
            'expires_at' => new Expression("clock_timestamp() + interval '30 minutes'"),
        ])->execute();
    }

    public function processOne(): bool
    {
        $db = ApplicationRuntime::db();
        $job = $db->createCommand(
            "UPDATE delivery_outbox SET lease = gen_random_uuid(), attempts = attempts + 1,
                available_at = clock_timestamp() + interval '3 minutes'
             WHERE id = (SELECT id FROM delivery_outbox WHERE outcome IS NULL AND available_at <= clock_timestamp()
                ORDER BY available_at, id FOR UPDATE SKIP LOCKED LIMIT 1)
             RETURNING *, expires_at <= clock_timestamp() AS expired"
        )->queryOne();
        if (!$job) {
            return false;
        }
        try {
            $outcome = $job['expired'] || $job['attempts'] > 5 ? 'failed' : $this->deliver($job);
        } catch (\Throwable $exception) {
            $outcome = 'failed';
        }
        if ($outcome === 'failed' && $job['attempts'] < 5 && !$job['expired']) {
            $delay = 15 * (2 ** ((int)$job['attempts'] - 1));
            $changes = ['available_at' => new Expression("clock_timestamp() + interval '{$delay} seconds'")];
        } else {
            $changes = ['outcome' => $outcome, 'payload' => null];
        }
        $db->createCommand()->update('delivery_outbox', $changes + ['lease' => null], [
            'id' => $job['id'], 'lease' => $job['lease'],
        ])->execute();
        return true;
    }

    private function deliver(array $job): string
    {
        $data = json_decode((new CryptoService())->decrypt($job['payload']), true, 8, JSON_THROW_ON_ERROR);
        if ($job['kind'] === 'mail') {
            $valid = ApplicationRuntime::db()->createCommand(
                "SELECT EXISTS (SELECT FROM one_time_tokens t JOIN users u ON u.id = t.user_id
                 WHERE t.token_hash = :hash AND t.user_id = :user AND t.used_at IS NULL
                   AND t.expires_at > clock_timestamp() AND u.status = 'active' AND u.source = 'local'
                   AND u.email = :email)",
                [':hash' => $job['token_hash'], ':user' => $job['user_id'], ':email' => $data['to']]
            )->queryScalar();
            if (!$valid) {
                return 'cancelled';
            }
            return $this->mail->send($data['to'], $data['subject'], $data['body']) ? 'delivered' : 'failed';
        }

        $client = OAuthClient::findOne(['client_id' => $data['client'], 'enabled' => true]);
        if (!$client || $client->backchannel_logout_uri !== $data['uri']) {
            return 'cancelled';
        }
        $token = (new OidcService())->issueLogoutToken($job['user_id'], $data['client'], $job['id']);
        $result = $this->http->request(
            $data['uri'],
            'POST',
            http_build_query(['logout_token' => $token]),
            ['Content-Type: application/x-www-form-urlencoded']
        );
        return $result !== null ? 'delivered' : 'failed';
    }

    public function report(): void
    {
        $metrics = new MetricsService();
        $row = ApplicationRuntime::db()->createCommand(
            "SELECT COALESCE(extract(epoch FROM now() - min(created_at) FILTER (WHERE outcome IS NULL)), 0) AS age,
                count(*) FILTER (WHERE outcome = 'failed') AS failed
             FROM delivery_outbox"
        )->queryOne();
        $metrics->setGauge('outbox_oldest_seconds', (float)$row['age']);
        $metrics->setGauge('outbox_failed', (float)$row['failed']);
    }
}
