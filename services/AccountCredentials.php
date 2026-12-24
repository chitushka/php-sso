<?php

namespace app\services;

use app\models\OneTimeToken;
use app\models\RefreshToken;
use app\models\Session;
use app\models\User;
use yii\db\Expression;

final class AccountCredentials
{
    public static function lock(string $id): ?User
    {
        return User::findBySql('SELECT * FROM users WHERE id = :id FOR UPDATE', [':id' => $id])->one();
    }

    public static function revokeSessionGrants(string $sessionId): void
    {
        RefreshToken::updateAll(['revoked_at' => new Expression('clock_timestamp()')], [
            'session_id' => $sessionId, 'revoked_at' => null,
        ]);
        ApplicationRuntime::db()->createCommand()->delete('oauth_authorization_codes', [
            'session_id' => $sessionId, 'used_at' => null,
        ])->execute();
    }

    public static function revoke(User $user): void
    {
        $userId = (string)$user->getPrimaryKey();
        $db = ApplicationRuntime::db();
        $db->createCommand('SELECT id FROM users WHERE id = :id FOR UPDATE', [':id' => $userId])->queryScalar();
        $clients = $db->createCommand(
            'SELECT DISTINCT c.client_id, c.backchannel_logout_uri FROM oauth_clients c
             WHERE c.enabled AND c.backchannel_logout_uri IS NOT NULL AND c.backchannel_logout_uri <> :empty
               AND (EXISTS (SELECT FROM session_clients sc JOIN sessions s ON s.id = sc.session_id
                    WHERE sc.client_id = c.client_id AND s.user_id = :user AND s.revoked_at IS NULL
                      AND s.expires_at > clock_timestamp())
                 OR EXISTS (SELECT FROM refresh_tokens r WHERE r.client_id = c.client_id AND r.user_id = :user
                      AND r.revoked_at IS NULL AND r.expires_at > clock_timestamp()))',
            [':user' => $userId, ':empty' => '']
        )->queryAll();
        foreach ($clients as $client) {
            (new DeliveryOutbox())->enqueue('logout', $userId, [
                'client' => $client['client_id'], 'uri' => $client['backchannel_logout_uri'],
            ]);
        }
        $invalidBefore = ApplicationRuntime::db()->createCommand(
            "UPDATE users
             SET tokens_invalid_before = GREATEST(
                 clock_timestamp(),
                 COALESCE(tokens_invalid_before, '-infinity'::timestamptz) + interval '1 microsecond'
             )
             WHERE id = :id
             RETURNING tokens_invalid_before",
            [':id' => $userId]
        )->queryScalar();
        if ($invalidBefore === false) {
            throw new \RuntimeException('failed to invalidate credentials');
        }
        $user->setAttribute('tokens_invalid_before', $invalidBefore);
        Session::updateAll(
            ['revoked_at' => new Expression('now()')],
            ['user_id' => $userId, 'revoked_at' => null]
        );
        RefreshToken::updateAll(
            ['revoked_at' => new Expression('now()')],
            ['user_id' => $userId, 'revoked_at' => null]
        );
        ApplicationRuntime::db()->createCommand()->delete('oauth_authorization_codes', [
            'user_id' => $userId, 'used_at' => null,
        ])->execute();
        OneTimeToken::deleteAll([
            'user_id' => $userId,
            'purpose' => OneTimeToken::PURPOSE_MFA_LOGIN,
        ]);
    }
}
