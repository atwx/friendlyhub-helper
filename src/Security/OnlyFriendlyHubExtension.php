<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Security;

use Atwx\FriendlyHub\Control\FriendlyHubController;
use Atwx\FriendlyHub\Oidc\Settings;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Core\Extension;
use SilverStripe\Security\Security;

/**
 * With `FriendlyHubController.only_friendlyhub` the login page of the site is friendlyhub: opening it sends people
 * straight to the sign-in with friendlyhub, and the other ways to log in (email and password, …) are hidden.
 * The page itself (with only "Sign in with friendlyhub") is shown once after a failed sign-in and when someone
 * came back from friendlyhub without signing in (friendlyhub/cancel), so there is no loop.
 *
 * Emergency access: `Security/login?local=1` shows the full login page (e.g. for a local administrator when
 * friendlyhub is down). Silvergate's login does not use the login page and keeps working.
 *
 * @property Security $owner
 */
class OnlyFriendlyHubExtension extends Extension
{
    public const CANCELLED_KEY = 'FriendlyHub.Cancelled';

    protected function onBeforeSecurityLogin(): ?HTTPResponse
    {
        $request = $this->owner->getRequest();
        if (!FriendlyHubController::config()->get('only_friendlyhub') || !Settings::fromEnvironment()
            || $request->getVar('local')
        ) {
            return null;
        }
        $authenticators = $this->owner->getAuthenticators();
        if (isset($authenticators['friendlyhub'])) {
            $this->owner->setAuthenticators(['friendlyhub' => $authenticators['friendlyhub']]);
        }
        if (!$request->isGET() || Security::getCurrentUser()) {
            return null;
        }
        $session = $request->getSession();
        // Back without signing in, or the sign-in failed: show the page once (with the message), no loop.
        if ($session->get(self::CANCELLED_KEY)) {
            $session->clear(self::CANCELLED_KEY);
            return null;
        }
        $backURL = (string) $request->getVar('BackURL');
        return HTTPResponse::create()->redirect(FriendlyHubController::loginLink($backURL));
    }
}
