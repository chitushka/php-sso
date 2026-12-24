<?php

namespace app\services;

use yii\web\Request;

class RateLimitService
{
    public function check(string $route, Request $request): array
    {
        $routes = ApplicationRuntime::param('rateLimitedRoutes', []);
        if (!in_array($route, $routes, true)) {
            return ['allowed' => true];
        }

        $ip = $this->consume($route . '|ip|' . $request->userIP);
        if (!$ip['allowed']) {
            return $ip;
        }
        $key = $this->subject($route, $request);
        return $key === '' ? $ip : $this->consume($route . '|subject|' . $key);
    }

    private function subject(string $route, Request $request): string
    {
        if (in_array($route, ['auth/login', 'auth/forgot-password', 'auth/verify-mfa', 'auth/reset-password'], true)) {
            $data = json_decode($request->rawBody, true);
            $fields = [
                'auth/login' => 'username',
                'auth/forgot-password' => 'login',
                'auth/verify-mfa' => 'mfa_token',
                'auth/reset-password' => 'token',
            ];
            $value = $data[$fields[$route]] ?? '';
            return is_string($value) ? strtolower(trim($value)) : '';
        }
        if (strpos($route, 'broker/') === 0) {
            return (string)$request->get('providerCode', '');
        }
        if (strpos($route, 'oauth/') === 0) {
            $client = $request->post('client_id', '');
            $header = (string)$request->headers->get('Authorization', '');
            if (stripos($header, 'Basic ') === 0) {
                $decoded = base64_decode(substr($header, 6), true);
                $client = $decoded ? urldecode(explode(':', $decoded, 2)[0]) : '';
            }
            return is_string($client) ? $client : '';
        }
        return '';
    }

    private function consume(string $identity): array
    {
        $capacity = max(1.0, (float)ApplicationRuntime::param('rateLimitBurst', 10));
        $refillPerSecond = max(
            1.0 / 3600.0,
            ((float)ApplicationRuntime::param('rateLimitPerMinute', 30)) / 60.0
        );
        $key = hash('sha256', $identity);
        $now = microtime(true);
        $state = ApplicationRuntime::db()->createCommand(<<<'SQL'
INSERT INTO rate_limit_buckets(bucket_key, tokens, updated_at, expires_at, last_allowed)
VALUES (:key, :capacity - 1, :now, clock_timestamp() + make_interval(secs => :ttl), true)
ON CONFLICT (bucket_key) DO UPDATE SET
    tokens = CASE
        WHEN LEAST(:capacity, rate_limit_buckets.tokens + GREATEST(0, :now - rate_limit_buckets.updated_at) * :refill) >= 1
        THEN LEAST(:capacity, rate_limit_buckets.tokens + GREATEST(0, :now - rate_limit_buckets.updated_at) * :refill) - 1
        ELSE LEAST(:capacity, rate_limit_buckets.tokens + GREATEST(0, :now - rate_limit_buckets.updated_at) * :refill)
    END,
    updated_at = :now,
    expires_at = clock_timestamp() + make_interval(secs => :ttl),
    last_allowed = LEAST(:capacity, rate_limit_buckets.tokens + GREATEST(0, :now - rate_limit_buckets.updated_at) * :refill) >= 1
RETURNING last_allowed AS allowed, tokens AS available
SQL, [':key' => $key, ':capacity' => $capacity, ':now' => $now, ':refill' => $refillPerSecond, ':ttl' => (int)ceil($capacity / $refillPerSecond)])->queryOne();

        if (!filter_var($state['allowed'] ?? false, FILTER_VALIDATE_BOOLEAN)) {
            $retryAfter = (int)ceil((1.0 - (float)$state['available']) / $refillPerSecond);

            return [
                'allowed' => false,
                'retry_after' => max(1, $retryAfter),
            ];
        }

        return ['allowed' => true];
    }
}
