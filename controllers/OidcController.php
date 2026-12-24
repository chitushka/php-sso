<?php

namespace app\controllers;

use app\services\AuthService;
use app\services\OidcService;
use Yii;

class OidcController extends ApiController
{
    public function actionConfiguration(): array
    {
        return (new OidcService())->configuration();
    }

    public function actionJwks(): array
    {
        return (new OidcService())->jwks();
    }

    public function actionUserinfo(): array
    {
        Yii::$app->response->headers->set('WWW-Authenticate', 'Bearer realm="sso"');
        $auth = new AuthService();
        $authentication = $auth->authenticate(Yii::$app->request);
        if (!$authentication['user']) {
            return $this->fail(401, $authentication['error']);
        }
        $claims = $authentication['claims'];
        if (($claims['purpose'] ?? '') !== \app\services\JwtService::PURPOSE_OAUTH_USER) {
            return $this->fail(401, 'invalid token');
        }
        $user = $authentication['user'];

        $scope = (string)($claims['scope'] ?? '');
        Yii::$app->response->headers->remove('WWW-Authenticate');
        $scopes = array_filter(preg_split('/\s+/', trim($scope)));
        $data = [
            'sub' => $user->id,
        ];

        if (in_array('profile', $scopes, true)) {
            $data['preferred_username'] = $user->username;
            $data['source'] = $user->source;
        }

        if (in_array('email', $scopes, true)) {
            $data['email'] = $user->email;
        }

        return $data;
    }
}
