<?php

namespace app\services;

use app\services\results\ServiceResult;
use yii\web\Cookie;
use yii\web\Request;

final class AuthorizationInteraction
{
    public function begin(Request $request, string $step): ServiceResult
    {
        $id = JwtService::base64url(random_bytes(24));
        $browser = JwtService::base64url(random_bytes(32));
        $db = ApplicationRuntime::db();
        $db->createCommand('DELETE FROM pending_authorizations WHERE expires_at <= now()')->execute();
        $db->createCommand()->insert('pending_authorizations', [
            'id' => hash('sha256', $id),
            'browser_hash' => hash('sha256', $browser),
            'session_hash' => hash('sha256', $request->cookies->getValue('sso_session', '')),
            'params' => $request->getQueryParams(),
            'step' => $step,
        ])->execute();
        $target = '/oauth2/authorize?resume=' . $id;
        $redirect = '/login?continue=' . rawurlencode($target)
            . ($step === 'login' ? '&reauth=1' : '&consent=' . $id);
        return ServiceResult::success([], 302, [
            'redirect' => $redirect,
            'binding' => new Cookie([
                'name' => 'oidc_' . $id, 'value' => $browser, 'path' => '/oauth2',
                'secure' => (bool)ApplicationRuntime::param('cookieSecure'),
                'httpOnly' => true, 'sameSite' => Cookie::SAME_SITE_LAX, 'expire' => time() + 300,
            ]),
        ]);
    }

    public function read(Request $request, bool $consume): ?array
    {
        $id = $request->get('resume');
        if (!is_string($id) || !preg_match('/^[A-Za-z0-9_-]{32}$/D', $id)) {
            return null;
        }
        $where = ' WHERE id = :id AND browser_hash = :browser AND expires_at > clock_timestamp()';
        $sql = $consume ? 'DELETE FROM pending_authorizations' . $where . ' RETURNING *'
            : 'SELECT * FROM pending_authorizations' . $where;
        $row = ApplicationRuntime::db()->createCommand($sql, [
            ':id' => hash('sha256', $id),
            ':browser' => hash('sha256', $request->cookies->getValue('oidc_' . $id, '')),
        ])->queryOne();
        if (!$row) {
            return null;
        }
        $same = $row['session_hash'] === hash('sha256', $request->cookies->getValue('sso_session', ''));
        if (($row['step'] === 'consent') !== $same) {
            return null;
        }
        $row['params'] = json_decode($row['params'], true, 16, JSON_THROW_ON_ERROR);
        return $row;
    }
}
