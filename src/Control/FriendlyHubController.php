<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Control;

use Atwx\FriendlyHub\App\AppInfo;
use Atwx\FriendlyHub\App\SuiteApps;
use Atwx\FriendlyHub\Model\FriendlyHubSession;
use Atwx\FriendlyHub\Oidc\OidcClient;
use Atwx\FriendlyHub\Oidc\OidcException;
use Atwx\FriendlyHub\Oidc\Settings;
use Atwx\FriendlyHub\Roles\AppRoles;
use Atwx\FriendlyHub\Security\Grants;
use Atwx\FriendlyHub\Security\MemberProvisioner;
use Atwx\FriendlyHub\Security\OnlyFriendlyHubExtension;
use Atwx\FriendlyHub\Spaces\AppSpaces;
use Atwx\FriendlyHub\Tenancy\AppTenants;
use Atwx\FriendlyHub\Tenancy\TenantChooser;
use SilverStripe\Control\Controller;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Core\Validation\ValidationResult;
use SilverStripe\Security\Member;
use SilverStripe\Security\RememberLoginHash;
use SilverStripe\Security\IdentityStore;
use SilverStripe\Security\Security;
use Throwable;

/**
 * /friendlyhub/login starts the sign-in at FriendlyHub,
 * /friendlyhub/callback finishes it (this URL is the registered redirect URI).
 */
class FriendlyHubController extends Controller
{
    public const SESSION_KEY = 'FriendlyHub.Login';

    /** Session key with the `sid` of the friendlyhub session (back-channel and network-wide logout). */
    public const SESSION_SID_KEY = 'FriendlyHub.SID';

    /** Session key with the ID token of the sign-in (id_token_hint for the logout at friendlyhub). */
    public const SESSION_ID_TOKEN_KEY = 'FriendlyHub.IDToken';

    /** Session key with the time of the sign-in and whether the person chose to stay signed in. */
    public const SESSION_SIGNED_IN_KEY = 'FriendlyHub.SignedIn';

    /** Seconds a started sign-in stays valid. */
    private const LIFETIME = 600;

    private static array $allowed_actions = ['login', 'callback', 'cancel', 'backchannel', 'tenants', 'roles', 'spaces', 'app'];

    /**
     * Always stay signed in (Silverstripe's "remember me"), whatever the person chooses.
     */
    private static bool $remember_login = false;

    /**
     * Offer "Keep me signed in" next to the button. Without it a sign-in ends after max_session_hours (and is
     * renewed without a password while the friendlyhub session lasts).
     */
    private static bool $allow_remember = true;

    /**
     * The login page is friendlyhub: it sends people there right away and hides the other ways to log in
     * (OnlyFriendlyHubExtension; emergency access with Security/login?local=1).
     */
    private static bool $only_friendlyhub = false;

    /**
     * One role per person: friendlyhub's administration offers a choice of one instead of boxes. Should
     * several grants (person, group, all members) still give several, the site applies them as always (e.g.
     * TenancyRoles: the strongest).
     */
    private static bool $single_role = false;

    public static function loginLink(string $backURL = '', bool $remember = false): string
    {
        $query = array_filter(['BackURL' => $backURL, 'Remember' => $remember ? '1' : '']);
        return Director::absoluteURL('friendlyhub/login') . ($query ? '?' . http_build_query($query) : '');
    }

    public function login(HTTPRequest $request): HTTPResponse
    {
        // Already signed in here (e.g. opened again from friendlyhub's list of apps): no round trip needed.
        if (Security::getCurrentUser()) {
            return $this->redirect($this->safeBackURL((string) $request->requestVar('BackURL')) ?: Director::baseURL());
        }
        $settings = Settings::fromEnvironment();
        if (!$settings) {
            return $this->fail($request, 'friendlyhub login is not configured.');
        }
        try {
            $appTenant = Injector::inst()->get(AppTenants::class)->currentKey();
            $auth = $this->client($settings)->authorization($appTenant);
        } catch (Throwable $exception) {
            return $this->fail($request, $exception->getMessage());
        }
        $request->getSession()->set(self::SESSION_KEY, [
            'state' => $auth['state'],
            'nonce' => $auth['nonce'],
            'verifier' => $auth['verifier'],
            'app_tenant' => (string) $appTenant,
            'back' => $this->returnTo($settings, $this->safeBackURL((string) $request->requestVar('BackURL'))),
            'remember' => static::config()->get('allow_remember') && (string) $request->requestVar('Remember') === '1',
            'expires' => time() + self::LIFETIME,
        ]);
        return $this->redirect($auth['url']);
    }

    /**
     * Back from friendlyhub's login page without signing in ("back to the site"): the site's login page is
     * shown once instead of sending the person to friendlyhub again.
     */
    public function cancel(HTTPRequest $request): HTTPResponse
    {
        $request->getSession()->set(OnlyFriendlyHubExtension::CANCELLED_KEY, true);
        return $this->redirect($this->safeBackURL((string) $request->getVar('BackURL')) ?: Director::baseURL());
    }

    public function callback(HTTPRequest $request): HTTPResponse
    {
        $session = $request->getSession();
        // One attempt per started login, whatever happens next.
        $pending = $session->get(self::SESSION_KEY);
        $session->clear(self::SESSION_KEY);

        if (!is_array($pending) || (int) ($pending['expires'] ?? 0) < time()) {
            return $this->fail($request, 'No sign-in in progress or it has expired.');
        }
        if (!hash_equals((string) $pending['state'], (string) $request->getVar('state'))) {
            return $this->fail($request, 'State mismatch.');
        }
        if ($request->getVar('error')) {
            return $this->fail($request, 'Provider returned ' . (string) $request->getVar('error') . '.', true);
        }
        $code = (string) $request->getVar('code');
        $settings = Settings::fromEnvironment();
        if ($code === '' || !$settings) {
            return $this->fail($request, 'Missing code or configuration.');
        }

        try {
            $client = $this->client($settings);
            $claims = $client->claimsForCode(
                $code,
                (string) $pending['verifier'],
                (string) $pending['nonce'],
                (string) ($pending['app_tenant'] ?? '')
            );
            $this->lastIdToken = $client->lastIdToken();
            // Platform staff of friendlyhub at a tenant they were given nothing in: roles and spaces are those of
            // their own tenants (`app_tenants`) and must not become a membership in the one they came for.
            $platform = ($claims['platform_sign_in'] ?? false) === true;
            $granted = $platform ? array_diff_key($claims, ['app_tenant' => true]) : $claims;
            $roles = $this->grantedRoles($granted);
            if ($roles === []) {
                $this->takeAwayRoles($granted);
                return $this->fail($request, 'friendlyhub gave no role for this site.', true);
            }
            $member = MemberProvisioner::singleton()->memberFor($claims);
            Grants::singleton()->apply($member, $roles ?? [], $granted);
            SuiteApps::singleton()->remember($member, $claims);
            // The site's tenant of this sign-in (the one friendlyhub chose, the last used one among several).
            $opened = TenantChooser::singleton()->open($member, $claims);
            if ($platform && $opened === null) {
                // friendlyhub lets platform staff in, the site has the last word on its tenant.
                return $this->fail($request, 'Platform staff without access to the tenant here.', true);
            }
            // The site may act on what friendlyhub says beyond roles, spaces and the tenant.
            $member->extend('onFriendlyHubSignIn', $claims);
        } catch (Throwable $exception) {
            return $this->fail($request, $exception->getMessage());
        }

        $remember = (bool) static::config()->get('remember_login') || !empty($pending['remember']);
        $sid = (string) ($claims['sid'] ?? '');
        $session->set(self::SESSION_SID_KEY, $sid);
        $session->set(self::SESSION_ID_TOKEN_KEY, $this->lastIdToken);
        // The friendlyhub tenant of the sign-in: a tenant created here is reported for it (TenantCreatedReporter).
        $session->set(self::SESSION_SIGNED_IN_KEY, [
            'at' => time(),
            'remember' => $remember,
            'tenant_id' => (int) ($claims['tenant_id'] ?? 0),
        ]);
        FriendlyHubSession::start($member, $sid);
        Injector::inst()->get(IdentityStore::class)->logIn($member, $remember, $request);
        return $this->redirect((string) ($pending['back'] ?: Director::baseURL()));
    }

    /**
     * Back-channel logout (OpenID Connect Back-Channel Logout 1.0): friendlyhub ends a session (sid) or all
     * sessions of a person (sub). The person's next request here is signed out (SessionMiddleware), "remember me"
     * logins are cleared. When the token says that access was taken away (`access_changed`), what friendlyhub gave
     * goes too: everything when there is no access left (`has_access: false`), otherwise the memberships in
     * tenants no longer named (`all_app_tenants`).
     */
    public function backchannel(HTTPRequest $request): HTTPResponse
    {
        $response = HTTPResponse::create('', 200)->addHeader('Cache-Control', 'no-store');
        $settings = Settings::fromEnvironment();
        $token = (string) $request->postVar('logout_token');
        if (!$request->isPOST() || !$settings || $token === '') {
            return $response->setStatusCode(400);
        }
        try {
            $claims = $this->client($settings)->validateLogoutToken($token);
        } catch (Throwable $exception) {
            error_log('friendlyhub back-channel logout refused: ' . $exception->getMessage());
            return $response->setStatusCode(400);
        }
        $member = Member::get()->filter('FriendlyHubSubject', (string) $claims['sub'])->first();
        if (!$member instanceof Member) {
            return $response;
        }
        $accessChanged = ($claims['access_changed'] ?? false) === true;
        // Access taken away: all sign-ins of the person end, not only the one of this friendlyhub session.
        FriendlyHubSession::revoke($member, $accessChanged ? '' : (string) ($claims['sid'] ?? ''));
        RememberLoginHash::get()->filter('MemberID', (int) $member->ID)->removeAll();
        if ($accessChanged) {
            Grants::singleton()->afterRevocation($member, $claims);
        }
        return $response;
    }

    /**
     * friendlyhub asks which tenants this site has (to assign them in its administration).
     * Only a token signed by friendlyhub for this client is answered.
     */
    /**
     * The site's tenants, for friendlyhub's administration (AppTenants).
     */
    public function tenants(HTTPRequest $request): HTTPResponse
    {
        return $this->directory($request, 'tenant-directory', static function (): array {
            return ['tenants' => array_values(Injector::inst()->get(AppTenants::class)->tenants())];
        });
    }

    /**
     * The site's roles, for friendlyhub's administration (AppRoles).
     */
    public function roles(HTTPRequest $request): HTTPResponse
    {
        return $this->directory($request, 'role-directory', static function (): array {
            return [
                'roles' => array_values(Injector::inst()->get(AppRoles::class)->roles()),
                'single_role' => (bool) static::config()->get('single_role'),
            ];
        });
    }

    /**
     * The site's spaces, for friendlyhub's administration (AppSpaces).
     */
    public function spaces(HTTPRequest $request): HTTPResponse
    {
        return $this->directory($request, 'space-directory', static function (): array {
            return ['spaces' => array_values(Injector::inst()->get(AppSpaces::class)->spaces())];
        });
    }

    /**
     * Icon and short description of the site, for friendlyhub's list of apps (AppInfo).
     */
    public function app(HTTPRequest $request): HTTPResponse
    {
        return $this->directory($request, 'app-info', static function (): array {
            return ['app' => AppInfo::singleton()->info()];
        });
    }

    /**
     * Answers friendlyhub, after checking the short-lived, single-use token it signed for this
     * client and purpose (checked against friendlyhub's JWKS, so there is no second secret).
     */
    private function directory(HTTPRequest $request, string $purpose, callable $body): HTTPResponse
    {
        $settings = Settings::fromEnvironment();
        $header = (string) $request->getHeader('Authorization');
        $response = HTTPResponse::create('', 200)
            ->addHeader('Content-Type', 'application/json; charset=utf-8')
            ->addHeader('Cache-Control', 'no-store');
        try {
            if (!$settings || !preg_match('/^Bearer ([A-Za-z0-9._-]+)$/', $header, $matches)) {
                throw new OidcException('Missing token.');
            }
            $this->client($settings)->validateServiceToken($matches[1], $purpose);
        } catch (Throwable $exception) {
            error_log('friendlyhub ' . $purpose . ' refused: ' . $exception->getMessage());
            return $response->setStatusCode(401)->setBody('{"error":"invalid_token"}');
        }
        return $response->setBody(json_encode($body(), JSON_THROW_ON_ERROR));
    }

    /**
     * The roles of this sign-in that the site knows: null when the site offers no roles (then friendlyhub
     * only says who someone is), an empty list when it does but gave none of them.
     *
     * @return list<string>|null
     */
    private function grantedRoles(array $claims): ?array
    {
        $known = array_column(Injector::inst()->get(AppRoles::class)->roles(), 'key');
        if (!$known) {
            return null;
        }
        $given = is_array($claims['roles'] ?? null) ? $claims['roles'] : [];
        return array_values(array_intersect($known, array_filter($given, 'is_string')));
    }

    /**
     * Someone known here who has lost every role also loses what the roles gave, even though the sign-in is
     * refused (so nothing is left over for another way in).
     */
    private function takeAwayRoles(array $claims): void
    {
        $sub = (string) ($claims['sub'] ?? '');
        $member = $sub !== '' ? Member::get()->filter('FriendlyHubSubject', $sub)->first() : null;
        if ($member instanceof Member) {
            Grants::singleton()->takeAway($member, $claims);
        }
    }

    private string $lastIdToken = '';

    protected function client(Settings $settings): OidcClient
    {
        return OidcClient::create($settings);
    }

    /**
     * Only local targets; everything else falls back to the start page.
     */
    protected function safeBackURL(string $url): string
    {
        return $url !== '' && Director::is_site_url($url) && !str_starts_with($url, '//') ? $url : '';
    }

    /**
     * Several hosts (e.g. a subdomain per tenant, with a shared session cookie) may use one redirect URI on a
     * central host: the full address is kept then, so that people come back to the host they started on.
     */
    private function returnTo(Settings $settings, string $back): string
    {
        $callbackHost = strtolower((string) parse_url($settings->redirectURI, PHP_URL_HOST));
        if ($callbackHost === strtolower((string) Director::hostName())) {
            return $back;
        }
        return (string) Director::absoluteURL($back !== '' ? $back : Director::baseURL());
    }

    /**
     * Logs the reason, tells people only that sign-in did not work, and goes
     * back to the login page. An error from the provider (e.g. no access to
     * this app) gets its own hint. Never a fallback to a successful login.
     */
    private function fail(HTTPRequest $request, string $reason, bool $providerError = false): HTTPResponse
    {
        error_log('friendlyhub sign-in failed: ' . $reason);
        $message = $providerError
            ? _t(self::class . '.DENIED', 'friendlyhub did not allow the sign-in. You may not have access to this app yet.')
            : _t(self::class . '.FAILED', 'Signing in with friendlyhub did not work. Please try again.');
        // With only_friendlyhub the login page then shows the message instead of going to friendlyhub again.
        $request->getSession()->set(OnlyFriendlyHubExtension::CANCELLED_KEY, true);
        $request->getSession()
            ->set('Security.Message.message', $message)
            ->set('Security.Message.type', ValidationResult::TYPE_ERROR)
            ->set('Security.Message.cast', ValidationResult::CAST_TEXT);
        return $this->redirect(Security::login_url());
    }
}
