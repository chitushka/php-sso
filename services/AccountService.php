<?php

namespace app\services;

use app\models\OneTimeToken;
use app\models\User;
use yii\db\Expression;

class AccountService
{
    private const RESET_TTL = 3600;
    private const VERIFY_TTL = 86400;

    public function forgotPassword(string $login): void
    {
        $login = trim($login);
        if ($login === '') {
            return;
        }

        $started = hrtime(true);
        try {
            $this->queuePasswordReset($login);
        } catch (\Throwable $exception) {
            \Yii::error('password recovery could not be queued', 'mail');
        } finally {
            $delay = 100000 - (int)((hrtime(true) - $started) / 1000);
            if ($delay > 0) {
                usleep($delay);
            }
        }
    }

    private function queuePasswordReset(string $login): void
    {
        // При совпадении имени и адреса приоритет имеет имя пользователя.
        $user = User::findOne(['username' => $login]);
        if (!$user) {
            $user = User::findOne(['email' => User::normalizeEmail($login)]);
        }
        if (!$user || $user->source !== User::SOURCE_LOCAL || $user->status !== User::STATUS_ACTIVE || $user->email === '') {
            return;
        }

        $transaction = ApplicationRuntime::db()->beginTransaction();
        try {
            $user = $this->currentPrincipal($user);
            if (
                !$user || $user->source !== User::SOURCE_LOCAL
                || ($user->username !== $login && $user->email !== User::normalizeEmail($login))
            ) {
                $transaction->rollBack();
                return;
            }
            $outbox = new DeliveryOutbox();
            if (!$outbox->canSend($user->id, $user->email)) {
                $transaction->rollBack();
                return;
            }
            $token = $this->createToken($user, OneTimeToken::PURPOSE_PASSWORD_RESET, self::RESET_TTL);
            $link = $this->issuerUrl('/reset-password?token=' . rawurlencode($token));
            $body = sprintf(
                "Hello %s,\n\nA password reset was requested for your account.\nOpen the link below within 1 hour to set a new password:\n\n%s\n\nIf you did not request this, ignore this message.",
                $user->username,
                $link
            );
            $outbox->enqueue('mail', $user->id, [
                'to' => $user->email, 'subject' => 'Password reset', 'body' => $body,
            ], hash('sha256', $token));
            AuditService::record($user->id, 'password_reset_requested', 'user', $user->id, true);
            $transaction->commit();
        } catch (\Throwable $exception) {
            if ($transaction->isActive) {
                $transaction->rollBack();
            }
            throw $exception;
        }
    }

    public function resetPassword(string $token, string $password): array
    {
        $passwordError = PasswordPolicy::validate($password);
        if ($passwordError !== null) {
            return ['status' => 400, 'data' => ['error' => $passwordError]];
        }

        $transaction = ApplicationRuntime::db()->beginTransaction();
        try {
            $user = $this->consumeToken(OneTimeToken::PURPOSE_PASSWORD_RESET, $token);
            if (!$user || $user->source !== User::SOURCE_LOCAL) {
                $transaction->rollBack();
                return ['status' => 400, 'data' => ['error' => 'invalid or expired token']];
            }

            $user->password_hash = PasswordHasher::hash($password);
            if (!$user->save(false, ['password_hash'])) {
                throw new \RuntimeException('failed to update password');
            }
            AccountCredentials::revoke($user);
            OneTimeToken::deleteAll([
                'user_id' => $user->id, 'purpose' => OneTimeToken::PURPOSE_PASSWORD_RESET, 'used_at' => null,
            ]);
            AuditService::record($user->id, 'password_reset_completed', 'user', $user->id, true);
            $transaction->commit();
        } catch (\Throwable $exception) {
            if ($transaction->isActive) {
                $transaction->rollBack();
            }
            return ['status' => 500, 'data' => ['error' => 'failed to reset password']];
        }

        return ['status' => 200, 'data' => ['status' => 'password_reset']];
    }

    public function changePassword(User $user, string $oldPassword, string $newPassword): array
    {
        $passwordError = PasswordPolicy::validate($newPassword);
        if ($passwordError !== null) {
            return ['status' => 400, 'data' => ['error' => $passwordError]];
        }

        $transaction = ApplicationRuntime::db()->beginTransaction();
        try {
            $user = $this->currentPrincipal($user);
            if (!$user || $user->source !== User::SOURCE_LOCAL || !$user->password_hash) {
                $transaction->rollBack();
                return ['status' => 400, 'data' => ['error' => 'password is managed externally for this account']];
            }
            if (!PasswordHasher::verify($oldPassword, $user->password_hash)) {
                $transaction->rollBack();
                return ['status' => 400, 'data' => ['error' => 'current password is incorrect']];
            }
            $user->password_hash = PasswordHasher::hash($newPassword);
            if (!$user->save(false, ['password_hash'])) {
                throw new \RuntimeException('failed to update password');
            }
            AccountCredentials::revoke($user);
            OneTimeToken::deleteAll([
                'user_id' => $user->id, 'purpose' => OneTimeToken::PURPOSE_PASSWORD_RESET, 'used_at' => null,
            ]);
            AuditService::record($user->id, 'password_changed', 'user', $user->id, true);
            $transaction->commit();
        } catch (\Throwable $exception) {
            if ($transaction->isActive) {
                $transaction->rollBack();
            }
            return ['status' => 500, 'data' => ['error' => 'failed to change password']];
        }

        return ['status' => 200, 'data' => ['status' => 'password_changed']];
    }

    public function updateProfile(User $user, array $body): array
    {
        $transaction = ApplicationRuntime::db()->beginTransaction();
        try {
            $user = $this->currentPrincipal($user);
            if (!$user) {
                $transaction->rollBack();
                return ['status' => 401, 'data' => ['error' => 'authentication changed']];
            }
            foreach (['first_name', 'last_name'] as $field) {
                if (array_key_exists($field, $body)) {
                    $user->{$field} = trim((string)$body[$field]);
                }
            }

            if (array_key_exists('attributes', $body)) {
                $attributes = $this->normalizeAttributes($body['attributes']);
                if ($attributes === null) {
                    $transaction->rollBack();
                    return ['status' => 400, 'data' => ['error' => 'attributes must be an object with scalar values']];
                }
                $user->attributes = json_encode($attributes);
            }

            $user->updated_at = new Expression('now()');

            if (!$user->save(false, ['first_name', 'last_name', 'attributes', 'updated_at'])) {
                $transaction->rollBack();
                return ['status' => 400, 'data' => ['error' => 'invalid profile payload']];
            }
            $user->refresh();

            AuditService::record($user->id, 'profile_updated', 'user', $user->id);

            $transaction->commit();
            return ['status' => 200, 'data' => $user->publicData()];
        } catch (\Throwable $exception) {
            if ($transaction->isActive) {
                $transaction->rollBack();
            }
            return ['status' => 500, 'data' => ['error' => 'failed to update profile']];
        }
    }

    private function currentPrincipal(User $principal): ?User
    {
        $current = AccountCredentials::lock($principal->id);
        return $current && $current->status === User::STATUS_ACTIVE
            && $current->source === $principal->source
            && $current->tokens_invalid_before === $principal->tokens_invalid_before
            ? $current : null;
    }

    private function normalizeAttributes($value): ?array
    {
        if (!is_array($value)) {
            return null;
        }

        $attributes = [];
        foreach ($value as $key => $item) {
            if (!is_scalar($item) && $item !== null) {
                return null;
            }
            $attributes[(string)$key] = $item === null ? '' : (string)$item;
        }

        return $attributes;
    }

    public function requestEmailVerification(User $user): array
    {
        if ((bool)$user->email_verified) {
            return ['status' => 400, 'data' => ['error' => 'email already verified']];
        }

        $transaction = ApplicationRuntime::db()->beginTransaction();
        try {
            $user = $this->currentPrincipal($user);
            if (!$user || $user->source !== User::SOURCE_LOCAL || $user->email_verified) {
                $transaction->rollBack();
                return ['status' => 400, 'data' => ['error' => 'email cannot be verified']];
            }
            $outbox = new DeliveryOutbox();
            if (!$outbox->canSend($user->id, $user->email)) {
                $transaction->rollBack();
                return ['status' => 429, 'data' => ['error' => 'too many requests']];
            }
            $token = $this->createToken($user, OneTimeToken::PURPOSE_EMAIL_VERIFY, self::VERIFY_TTL);
            $link = $this->issuerUrl('/verify-email?token=' . rawurlencode($token));
            $body = sprintf(
                "Hello %s,\n\nConfirm your email address by opening the link below within 24 hours:\n\n%s",
                $user->username,
                $link
            );
            $outbox->enqueue('mail', $user->id, [
                'to' => $user->email, 'subject' => 'Verify your email', 'body' => $body,
            ], hash('sha256', $token));
            AuditService::record($user->id, 'email_verification_requested', 'user', $user->id);
            $transaction->commit();
        } catch (\Throwable $exception) {
            if ($transaction->isActive) {
                $transaction->rollBack();
            }
            return ['status' => 500, 'data' => ['error' => 'failed to create verification token']];
        }
        return ['status' => 200, 'data' => ['status' => 'queued']];
    }

    public function verifyEmail(string $token): array
    {
        $transaction = ApplicationRuntime::db()->beginTransaction();
        try {
            $user = $this->consumeToken(OneTimeToken::PURPOSE_EMAIL_VERIFY, $token);
            if (!$user) {
                $transaction->rollBack();
                return ['status' => 400, 'data' => ['error' => 'invalid or expired token']];
            }

            $user->email_verified = true;
            $user->updated_at = new Expression('now()');
            $fields = ['email_verified', 'updated_at'];
            if ($user->status === User::STATUS_PENDING) {
                $user->status = User::STATUS_ACTIVE;
                $fields[] = 'status';
            }
            if (!$user->save(false, $fields)) {
                throw new \RuntimeException('failed to verify email');
            }
            AuditService::record($user->id, 'email_verified', 'user', $user->id);
            $transaction->commit();
        } catch (\Throwable $exception) {
            if ($transaction->isActive) {
                $transaction->rollBack();
            }
            return ['status' => 500, 'data' => ['error' => 'failed to verify email']];
        }

        return ['status' => 200, 'data' => ['status' => 'email_verified']];
    }

    private function createToken(User $user, string $purpose, int $ttl): string
    {
        $token = JwtService::base64url(random_bytes(32));
        OneTimeToken::deleteAll(['user_id' => $user->id, 'purpose' => $purpose, 'used_at' => null]);
        $model = new OneTimeToken();
        $model->user_id = $user->id;
        $model->purpose = $purpose;
        $model->token_hash = hash('sha256', $token);
        $model->expires_at = gmdate('Y-m-d H:i:sP', time() + $ttl);
        if (!$model->save(false)) {
            throw new \RuntimeException('failed to persist one-time token');
        }

        return $token;
    }

    private function consumeToken(string $purpose, string $token): ?User
    {
        if ($token === '') {
            return null;
        }

        $where = ['purpose' => $purpose, 'token_hash' => hash('sha256', $token), 'used_at' => null];
        $grant = OneTimeToken::findOne($where);
        $user = $grant ? AccountCredentials::lock($grant->user_id) : null;
        if (
            !$user || $user->source !== User::SOURCE_LOCAL || !$user->password_hash
            || ($user->status !== User::STATUS_ACTIVE
                && !($purpose === OneTimeToken::PURPOSE_EMAIL_VERIFY && $user->status === User::STATUS_PENDING))
        ) {
            return null;
        }
        $used = OneTimeToken::updateAll(
            ['used_at' => new Expression('clock_timestamp()')],
            ['and', $where, ['user_id' => $user->id], ['>', 'expires_at', new Expression('clock_timestamp()')]]
        );
        return $used === 1 ? $user : null;
    }

    private function issuerUrl(string $path): string
    {
        return rtrim((string)ApplicationRuntime::param('issuer'), '/') . $path;
    }
}
