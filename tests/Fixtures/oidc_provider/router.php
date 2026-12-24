<?php

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

function encodeUrl(string $value): string
{
    return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
}

$rotation = '/tmp/fixture-rotation';
if ($path === '/rotate') {
    file_put_contents($rotation, bin2hex(random_bytes(6)));
    echo 'rotated';
    return;
}
$kid = is_file($rotation) ? file_get_contents($rotation) : 'fixture';
$file = '/tmp/fixture-oidc-' . $kid . '.pem';
if (!file_exists($file)) {
    openssl_pkey_export_to_file(openssl_pkey_new(['private_key_bits' => 2048]), $file);
}
$key = openssl_pkey_get_private(file_get_contents($file));
if ($path === '/jwks') {
    $rsa = openssl_pkey_get_details($key)['rsa'];
    header('Content-Type: application/json');
    echo json_encode(['keys' => [[
        'kty' => 'RSA', 'kid' => $kid, 'n' => encodeUrl($rsa['n']), 'e' => encodeUrl($rsa['e']),
    ]]]);
    return;
}

if ($path === '/token') {
    parse_str(file_get_contents('php://input') ?: '', $body);
    $code = (string)($body['code'] ?? '');
    $context = '/tmp/oidc-' . encodeUrl(hash('sha256', $body['code_verifier'] ?? '', true));
    if (!is_file($context)) {
        http_response_code(400);
        return;
    }
    $nonce = file_get_contents($context);
    unlink($context);
    $claims = [
        'iss' => 'http://' . $_SERVER['HTTP_HOST'], 'sub' => $code, 'aud' => $body['client_id'],
        'iat' => time(), 'exp' => time() + 300, 'nonce' => $nonce,
    ];
    $invalid = [
        'issuer' => ['iss' => 'https://other.invalid'],
        'audience' => ['aud' => 'another-client'],
        'party' => ['azp' => 'another-party'],
        'expired' => ['exp' => time() - 1],
        'nonce' => ['nonce' => 'another-nonce'],
        'subject' => ['sub' => 'someone-else'],
    ];
    $claims = ($invalid[$code] ?? []) + $claims;
    $jwt = encodeUrl(json_encode(['kid' => $kid, 'alg' => 'RS256'])) . '.' . encodeUrl(json_encode($claims));
    openssl_sign($jwt, $signature, $key, OPENSSL_ALGO_SHA256);
    $jwt .= '.' . encodeUrl($code === 'signature' ? random_bytes(256) : $signature);

    header('Content-Type: application/json');
    echo json_encode([
        'id_token' => $jwt,
        'access_token' => $code,
        'token_type' => 'Bearer',
        'expires_in' => 300,
    ]);
    return;
}

if ($path === '/userinfo') {
    $authorization = (string)($_SERVER['HTTP_AUTHORIZATION'] ?? '');
    $subject = preg_replace('/^Bearer\s+/i', '', $authorization) ?: 'broker-user';
    $safe = strtolower(preg_replace('/[^A-Za-z0-9_.-]+/', '-', $subject) ?: 'broker-user');

    header('Content-Type: application/json');
    echo json_encode([
        'sub' => $subject,
        'email' => $safe . '@broker.example.test',
        'email_verified' => true,
        'preferred_username' => $safe,
    ]);
    return;
}

if ($path === '/authorize') {
    header('Content-Type: text/plain');
    if (preg_match('/^[A-Za-z0-9_-]{43}$/D', $_GET['code_challenge'] ?? '') && $_GET['code_challenge_method'] === 'S256') {
        file_put_contents('/tmp/oidc-' . $_GET['code_challenge'], $_GET['nonce']);
    }
    echo 'mock authorize endpoint';
    return;
}

http_response_code(404);
header('Content-Type: application/json');
echo json_encode(['error' => 'not found']);
