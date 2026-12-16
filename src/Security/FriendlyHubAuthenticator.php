<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Security;

use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Validation\ValidationResult;
use SilverStripe\Security\Authenticator;
use SilverStripe\Security\Member;
use SilverStripe\Security\MemberAuthenticator\LogoutHandler;

/**
 * Offers "Sign in with FriendlyHub" on the login page. The actual sign-in
 * happens in FriendlyHubController after the round trip to the provider.
 */
class FriendlyHubAuthenticator implements Authenticator
{
    public function supportedServices(): int
    {
        return Authenticator::LOGIN | Authenticator::LOGOUT;
    }

    public function getLoginHandler($link)
    {
        return FriendlyHubLoginHandler::create($link, $this);
    }

    public function authenticate(array $data, HTTPRequest $request, ?ValidationResult &$result = null)
    {
        return null;
    }

    public function checkPassword(Member $member, $password, ?ValidationResult &$result = null)
    {
        return null;
    }

    public function getLogoutHandler($link)
    {
        return LogoutHandler::create($link, $this);
    }

    public function getLostPasswordHandler($link)
    {
        return null;
    }

    public function getChangePasswordHandler($link)
    {
        return null;
    }
}
