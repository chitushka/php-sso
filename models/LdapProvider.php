<?php

namespace app\models;

/**
 * @property string $id
 * @property bool $enabled
 */
class LdapProvider extends ValidatedActiveRecord
{
    public static function tableName(): string
    {
        return 'ldap_providers';
    }
}
