<?php

namespace app\models;

/**
 * @property string|null $auth_method
 * @property bool $mfa_verified
 * @property string $created_at
 */
class Session extends ValidatedActiveRecord
{
    public static function tableName(): string
    {
        return 'sessions';
    }
}
