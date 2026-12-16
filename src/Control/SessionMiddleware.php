<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Control;

use Atwx\FriendlyHub\Model\FriendlyHubSession;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\Middleware\HTTPMiddleware;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Security\IdentityStore;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;

/**
 * Ends sign-ins with friendlyhub here:
 * - when friendlyhub ended them (back-channel logout, see FriendlyHubController::backchannel());
 * - after max_session_hours, unless the person chose to stay signed in. A page request is then sent through the
 *   sign-in again, which needs no password while the friendlyhub session lasts.
 */
class SessionMiddleware implements HTTPMiddleware
{
    use Configurable;

    private static int $max_session_hours = 8;

    public function process(HTTPRequest $request, callable $delegate)
    {
        $member = Security::getCurrentUser();
        if (!$member instanceof Member || !$request->hasSession()) {
            return $delegate($request);
        }
        $session = $request->getSession();
        $sid = (string) $session->get(FriendlyHubController::SESSION_SID_KEY);
        $signedIn = $session->get(FriendlyHubController::SESSION_SIGNED_IN_KEY);
        if ($sid === '' && !is_array($signedIn)) {
            // Not signed in with friendlyhub (or by "remember me" in a new session, which a revocation clears).
            return $delegate($request);
        }
        if ($sid !== '' && FriendlyHubSession::isRevoked($sid, (int) $member->ID)) {
            $this->signOut($request);
            return $delegate($request);
        }
        $maxAge = (int) static::config()->get('max_session_hours') * 3600;
        $remembered = is_array($signedIn) && !empty($signedIn['remember']);
        $age = is_array($signedIn) ? time() - (int) ($signedIn['at'] ?? 0) : 0;
        if (!$remembered && $maxAge > 0 && $age > $maxAge) {
            $this->signOut($request);
            if ($this->isPageRequest($request)) {
                // Renewed without a password while the friendlyhub session lasts.
                return HTTPResponse::create()->redirect(
                    FriendlyHubController::loginLink('/' . ltrim($request->getURL(true), '/'))
                );
            }
        }
        return $delegate($request);
    }

    private function signOut(HTTPRequest $request): void
    {
        Injector::inst()->get(IdentityStore::class)->logOut($request);
        $session = $request->getSession();
        $keys = [
            FriendlyHubController::SESSION_SID_KEY,
            FriendlyHubController::SESSION_ID_TOKEN_KEY,
            FriendlyHubController::SESSION_SIGNED_IN_KEY,
        ];
        foreach ($keys as $key) {
            $session->clear($key);
        }
    }

    private function isPageRequest(HTTPRequest $request): bool
    {
        return $request->httpMethod() === 'GET' && !$request->isAjax() && !$request->getHeader('HX-Request');
    }
}
