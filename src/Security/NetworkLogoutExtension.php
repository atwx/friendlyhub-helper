<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Security;

use Atwx\FriendlyHub\Control\FriendlyHubController;
use Atwx\FriendlyHub\Oidc\OidcClient;
use Atwx\FriendlyHub\Oidc\Settings;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\HTTPResponse_Exception;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Environment;
use SilverStripe\Core\Extension;
use SilverStripe\Security\MemberAuthenticator\LogoutHandler;
use Throwable;

/**
 * Signing out of a site that was signed in with friendlyhub signs out of friendlyhub too, and with that of all
 * the apps of that friendlyhub session (friendlyhub sends them a back-channel logout). The person is sent to
 * friendlyhub's end_session_endpoint with the ID token as id_token_hint and comes back to the site
 * (FRIENDLYHUB_POST_LOGOUT_REDIRECT_URI, default: the site's address; register it in friendlyhub).
 *
 * @property LogoutHandler $owner
 */
class NetworkLogoutExtension extends Extension
{
    use Configurable;

    private static bool $network_logout = true;

    private ?array $friendlyHub = null;

    protected function beforeLogout(): void
    {
        $session = $this->owner->getRequest()->getSession();
        $sid = (string) $session->get(FriendlyHubController::SESSION_SID_KEY);
        $this->friendlyHub = $sid !== '' && static::config()->get('network_logout')
            ? ['id_token' => (string) $session->get(FriendlyHubController::SESSION_ID_TOKEN_KEY)]
            : null;
        $keys = [
            FriendlyHubController::SESSION_SID_KEY,
            FriendlyHubController::SESSION_ID_TOKEN_KEY,
            FriendlyHubController::SESSION_SIGNED_IN_KEY,
        ];
        foreach ($keys as $key) {
            $session->clear($key);
        }
    }

    protected function afterLogout(): void
    {
        $settings = Settings::fromEnvironment();
        if ($this->friendlyHub === null || !$settings) {
            return;
        }
        try {
            $endpoint = OidcClient::create($settings)->discovery('end_session_endpoint');
        } catch (Throwable $exception) {
            error_log('friendlyhub logout: ' . $exception->getMessage());
            return;
        }
        $query = array_filter([
            'client_id' => $settings->clientID,
            'id_token_hint' => $this->friendlyHub['id_token'],
            'post_logout_redirect_uri' => static::postLogoutRedirectURI(),
        ]);
        // The logout handler would redirect to the login page; friendlyhub sends people back afterwards.
        throw new HTTPResponse_Exception(
            HTTPResponse::create()->redirect($endpoint . (str_contains($endpoint, '?') ? '&' : '?') . http_build_query($query))
        );
    }

    public static function postLogoutRedirectURI(): string
    {
        $uri = trim((string) Environment::getEnv('FRIENDLYHUB_POST_LOGOUT_REDIRECT_URI'));
        return $uri !== '' ? $uri : Director::absoluteBaseURL();
    }
}
