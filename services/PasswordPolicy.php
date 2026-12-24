<?php

namespace app\services;

class PasswordPolicy
{
    public static function validate(string $password): ?string
    {
        // Длина парольной фразы важнее искусственных правил состава.
        if (!preg_match('//u', $password) || strpos($password, "\0") !== false) {
            return 'password must be valid UTF-8 without null bytes';
        }
        $length = mb_strlen($password, 'UTF-8');
        if ($length < 12) {
            return 'password must contain at least 12 characters';
        }

        if ($length > 128) {
            return 'password must not exceed 128 characters';
        }

        $common = [
            'password1234', 'password12345', 'password123456', '123456789012',
            '1234567890123', '12345678901234', '1234567890123456', 'qwerty123456',
            'qwertyuiop123', 'iloveyou1234', 'administrator', 'changeme1234',
        ];
        if (in_array(mb_strtolower($password, 'UTF-8'), $common, true)) {
            return 'password is too common';
        }

        return null;
    }
}
