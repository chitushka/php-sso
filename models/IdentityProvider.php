<?php

namespace app\models;

/**
 * @property string $id
 * @property string $authorize_url
 * @property string $token_url
 * @property string $userinfo_url
 * @property string|null $issuer
 * @property string|null $jwks_url
 * @property string $signing_alg
 * @property string $client_id
 * @property string $updated_at
 * @property string $scopes
 */
class IdentityProvider extends ValidatedActiveRecord
{
    public const TYPE_OIDC = 'oidc';
    public const SUPPORTED_TYPES = [self::TYPE_OIDC];

    public static function tableName(): string
    {
        return 'identity_providers';
    }

    public function rules(): array
    {
        return array_merge(parent::rules(), [
            [['type'], 'in', 'range' => self::SUPPORTED_TYPES, 'skipOnEmpty' => false],
        ]);
    }
}
