<?php

namespace app\models;

/**
 * @property string|null $session_id
 * @property string|null $auth_method
 * @property bool $mfa_verified
 * @property int|null $auth_time
 */
class OAuthAuthorizationCode extends ValidatedActiveRecord
{
    public static function tableName(): string
    {
        return 'oauth_authorization_codes';
    }

    public function rules(): array
    {
        return array_merge(parent::rules(), [
            [['code_challenge_method'], 'in', 'range' => ['S256'], 'skipOnEmpty' => true],
        ]);
    }
}
