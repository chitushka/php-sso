<?php

use Jumbojett\OpenIDConnectClient;
use League\OAuth2\Client\Provider\GenericProvider;

require __DIR__ . '/vendor/autoload.php';

if (getenv('SSO_ENV') !== 'test') {
    exit(1);
}
session_start();
$issuer = 'http://rp-app:8081';
$redirect = 'https://external-client.example.test/callback';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $_SESSION['fixture'] = json_decode(file_get_contents('php://input'), true, 8, JSON_THROW_ON_ERROR);
}
$fixture = $_SESSION['fixture'];
if ($fixture['library'] === 'oidc') {
    $client = new OpenIDConnectClient($issuer, $fixture['id'], $fixture['secret']);
    $client->setRedirectURL($redirect);
    $client->setCodeChallengeMethod('S256');
    $client->providerConfigParam(['token_endpoint_auth_methods_supported' => ['client_secret_post']]);
    $client->addScope(['profile', 'email']);
    try {
        $client->authenticate();
    } catch (\Throwable $error) {
        http_response_code(500);
        echo json_encode(['error' => get_class($error)]);
        exit;
    }
    echo json_encode(['sub' => $client->getVerifiedClaims('sub')]);
    exit;
}
$provider = new GenericProvider([
    'clientId' => $fixture['id'],
    'clientSecret' => $fixture['secret'],
    'redirectUri' => $redirect,
    'urlAuthorize' => $issuer . '/oauth2/authorize',
    'urlAccessToken' => $issuer . '/oauth2/token',
    'urlResourceOwnerDetails' => $issuer . '/oauth2/userinfo',
    'pkceMethod' => GenericProvider::PKCE_METHOD_S256,
]);
if (!isset($_GET['code'])) {
    $url = $provider->getAuthorizationUrl(['scope' => 'openid profile email', 'nonce' => bin2hex(random_bytes(16))]);
    $_SESSION['state'] = $provider->getState();
    $_SESSION['verifier'] = $provider->getPkceCode();
    header('Location: ' . $url);
    exit;
}
if (!hash_equals($_SESSION['state'], $_GET['state'])) {
    exit(1);
}
$provider->setPkceCode($_SESSION['verifier']);
$token = $provider->getAccessToken('authorization_code', ['code' => $_GET['code']]);
echo json_encode(['sub' => $provider->getResourceOwner($token)->toArray()['sub']]);
