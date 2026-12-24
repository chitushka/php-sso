<?php

namespace app\commands;

use app\models\User;
use app\services\AdminInvariantService;
use app\services\AuditService;
use app\services\BootstrapService;
use app\services\MfaService;
use app\services\PasswordHasher;
use app\services\PasswordPolicy;
use Yii;
use yii\console\Controller;

final class OperatorController extends Controller
{
    public function actionInvalidateAfterRestore(): int
    {
        return Yii::$app->db->transaction(function ($db): int {
            (new AdminInvariantService())->lock();
            foreach (
                ['sessions', 'refresh_tokens', 'oauth_authorization_codes', 'one_time_tokens',
                'mfa_recovery_codes', 'pending_authorizations', 'broker_login_states', 'delivery_outbox'] as $table
            ) {
                $db->createCommand()->delete($table)->execute();
            }
            $db->createCommand("UPDATE users SET tokens_invalid_before = clock_timestamp(),
                mfa_reenroll = mfa_enabled OR mfa_reenroll, mfa_enabled = false,
                mfa_secret = '', mfa_last_used_counter = 0")->execute();
            AuditService::record(null, 'restore_credentials_invalidated', 'installation', 'restore');
            return self::EXIT_CODE_NORMAL;
        });
    }

    public function actionInitialize(string $username, string $email): int
    {
        $password = rtrim((string)fgets(STDIN), "\r\n");
        $result = (new BootstrapService())->initializeFromConsole(compact('username', 'email', 'password'));
        $this->stdout(($result['data']['error'] ?? 'initialized') . PHP_EOL);
        return $result['status'] === 201 ? 0 : 1;
    }

    public function actionResetFactor(string $username): int
    {
        return Yii::$app->db->transaction(function ($db) use ($username): int {
            $user = User::findBySql(
                "SELECT * FROM users WHERE username = :name AND status = 'active' AND mfa_enabled FOR UPDATE",
                [':name' => $username]
            )->one();
            if (!$user) {
                return 1;
            }
            $this->resetFactor($user);
            AuditService::record(null, 'operator_factor_recovery', 'user', $user->id);
            return 0;
        });
    }

    private function resetFactor(User $user): void
    {
        $user->mfa_enabled = false;
        $user->mfa_reenroll = true;
        $user->mfa_secret = '';
        $user->mfa_last_used_counter = 0;
        if (!$user->save(false)) {
            throw new \RuntimeException('recovery failed');
        }
        (new MfaService())->revokeCredentials($user);
        foreach (['one_time_tokens', 'mfa_recovery_codes', 'oauth_authorization_codes'] as $table) {
            Yii::$app->db->createCommand()->delete($table, ['user_id' => $user->id])->execute();
        }
    }

    public function actionRecover(string $username): int
    {
        $password = rtrim((string)fgets(STDIN), "\r\n");
        if (PasswordPolicy::validate($password) !== null) {
            return 1;
        }
        return Yii::$app->db->transaction(function ($db) use ($username, $password): int {
            (new AdminInvariantService())->lock();
            $user = User::findBySql(
                "SELECT * FROM users WHERE username = :name AND source = 'local' FOR UPDATE",
                [':name' => $username]
            )->one();
            if (!$user) {
                return 1;
            }
            $user->password_hash = PasswordHasher::hash($password);
            $user->status = User::STATUS_ACTIVE;
            $this->resetFactor($user);
            $db->createCommand(
                "INSERT INTO user_roles(user_id,role_id) SELECT :id,id FROM roles WHERE code='admin'
                 ON CONFLICT DO NOTHING",
                [':id' => $user->id]
            )->execute();
            AuditService::record(null, 'operator_admin_recovery', 'user', $user->id);
            return 0;
        });
    }
}
