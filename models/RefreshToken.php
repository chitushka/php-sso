<?php

namespace app\models;

/**
 * @property string|null $session_id
 * @property string|null $family_expires_at
 * @property int|null $auth_time Исходное время OAuth grant, неизменное при ротации.
 * @property string $family_id
 * @property string $scope
 * @property string|null $auth_method
 * @property bool $mfa_verified
 */
class RefreshToken extends ValidatedActiveRecord
{
    public static function tableName(): string
    {
        return 'refresh_tokens';
    }
}
