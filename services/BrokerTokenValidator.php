<?php

namespace app\services;

use app\models\IdentityProvider;
use Yii;

final class BrokerTokenValidator
{
    private OutboundHttpService $http;

    public function __construct(OutboundHttpService $http)
    {
        $this->http = $http;
    }

    public function subject(IdentityProvider $provider, array $response, string $nonce): ?string
    {
        $jwt = $response['id_token'] ?? null;
        if (!is_string($jwt) || strlen($jwt) > 32768 || substr_count($jwt, '.') !== 2) {
            return null;
        }
        [$head, $body, $signature] = explode('.', $jwt);
        $header = json_decode($this->decode($head), true);
        $claims = json_decode($this->decode($body), true);
        $kid = $header['kid'] ?? null;
        if (
            !is_array($claims) || !is_string($kid) || $kid === '' || isset($header['crit'])
            || ($header['alg'] ?? null) !== 'RS256' || $provider->signing_alg !== 'RS256'
        ) {
            return null;
        }
        $key = $this->key($provider, $kid);
        if (!$key || openssl_verify("$head.$body", $this->decode($signature), $key, OPENSSL_ALGO_SHA256) !== 1) {
            return null;
        }

        $now = time();
        $aud = $claims['aud'] ?? null;
        $subject = $claims['sub'] ?? null;
        if (
            ($claims['iss'] ?? null) !== $provider->issuer
            || ($claims['nonce'] ?? null) !== $nonce
            || !is_string($subject) || !preg_match('/^[\x21-\x7e]{1,255}$/D', $subject)
            || ($aud !== $provider->client_id && $aud !== [$provider->client_id])
            || (array_key_exists('azp', $claims) && $claims['azp'] !== $provider->client_id)
            || !is_int($claims['exp'] ?? null) || $claims['exp'] <= $now
            || !is_int($claims['iat'] ?? null) || $claims['iat'] > $now + 30 || $claims['iat'] < $now - 630
            || $claims['exp'] <= $claims['iat']
            || (array_key_exists('nbf', $claims) && (!is_int($claims['nbf']) || $claims['nbf'] > $now + 30))
        ) {
            return null;
        }
        if (array_key_exists('at_hash', $claims)) {
            $expected = JwtService::base64url(substr(hash('sha256', $response['access_token'], true), 0, 16));
            if ($claims['at_hash'] !== $expected) {
                return null;
            }
        }
        return $subject;
    }

    private function key(IdentityProvider $provider, string $kid): ?string
    {
        $cache = Yii::$app->cache;
        $id = ['broker-jwks', $provider->id, $provider->issuer, $provider->jwks_url, $provider->updated_at];
        $keys = $cache->get($id);
        for ($attempt = 0; $attempt < 2; $attempt++) {
            $loaded = !is_array($keys);
            if ($loaded) {
                $response = $this->http->requestJson($provider->jwks_url, 'GET', null, ['Accept: application/json']);
                $keys = $response['keys'] ?? null;
                if (!is_array($keys) || count($keys) > 64 || !$keys) {
                    return null;
                }
                $cache->set($id, $keys, 300);
            }
            $match = null;
            foreach ($keys as $key) {
                if (($key['kid'] ?? null) !== $kid) {
                    continue;
                }
                if (
                    $match !== null || ($key['kty'] ?? null) !== 'RSA'
                    || ($key['use'] ?? 'sig') !== 'sig' || ($key['alg'] ?? 'RS256') !== 'RS256'
                    || (isset($key['key_ops']) && $key['key_ops'] !== ['verify'])
                ) {
                    return null;
                }
                $match = $key;
            }
            if ($match !== null) {
                return $this->publicKey($match);
            }
            if ($loaded) {
                break;
            }
            $keys = null;
        }
        return null;
    }

    private function decode($value): string
    {
        if (!is_string($value) || !preg_match('/^[A-Za-z0-9_-]+$/D', $value)) {
            return '';
        }
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);
        return $decoded !== false && JwtService::base64url($decoded) === $value ? $decoded : '';
    }

    private function publicKey(array $key): ?string
    {
        $n = $this->decode($key['n'] ?? null);
        $e = $this->decode($key['e'] ?? null);
        if (strlen($n) < 256 || strlen($n) > 1024 || ord($n[0]) < 128 || $e !== "\x01\x00\x01") {
            return null;
        }
        // PKCS#1 RSAPublicKey внутри SubjectPublicKeyInfo.
        $integer = "\x02\x82" . pack('n', strlen($n) + 1) . "\x00" . $n . "\x02\x03" . $e;
        $rsa = "\x00\x30\x82" . pack('n', strlen($integer)) . $integer;
        $info = hex2bin('300d06092a864886f70d0101010500') . "\x03\x82" . pack('n', strlen($rsa)) . $rsa;
        $der = "\x30\x82" . pack('n', strlen($info)) . $info;
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }
}
