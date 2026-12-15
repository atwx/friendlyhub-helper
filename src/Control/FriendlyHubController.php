<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Control;

use Atwx\FriendlyHub\App\AppInfo;
use Atwx\FriendlyHub\App\SuiteApps;
use Atwx\FriendlyHub\Oidc\OidcClient;
use Atwx\FriendlyHub\Oidc\OidcException;
use Atwx\FriendlyHub\Oidc\Settings;
use Atwx\FriendlyHub\Roles\AppRoles;
use Atwx\FriendlyHub\Security\MemberProvisioner;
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

    /** Session key with the `sid` of the FriendlyHub session (for later logout handling). */
    public const SESSION_SID_KEY = 'FriendlyHub.SID';

    /** Seconds a started sign-in stays valid. */
    private const LIFETIME = 600;

    private static array $allowed_actions = ['login', 'callback', 'tenants', 'roles', 'spaces', 'app'];

    private static bool $remember_login = false;

    public static function loginLink(string $backURL = ''): string
    {
        $link = Director::absoluteURL('friendlyhub/login');
        return $backURL !== '' ? $link . '?BackURL=' . rawurlencode($backURL) : $link;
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
            'back' => $this->safeBackURL((string) $request->requestVar('BackURL')),
            'expires' => time() + self::LIFETIME,
        ]);
        return $this->redirect($auth['url']);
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
            $claims = $this->client($settings)->claimsForCode(
                $code,
                (string) $pending['verifier'],
                (string) $pending['nonce'],
                (string) ($pending['app_tenant'] ?? '')
            );
            $roles = $this->grantedRoles($claims);
            if ($roles === []) {
                $this->takeAwayRoles($claims);
                return $this->fail($request, 'friendlyhub gave no role for this site.', true);
            }
            $member = MemberProvisioner::singleton()->memberFor($claims);
            $this->applyGrants($member, $roles ?? [], $claims);
            SuiteApps::singleton()->remember($member, $claims);
            // The site's tenant of this sign-in (the one friendlyhub chose, the last used one among several).
            TenantChooser::singleton()->open($member, $claims);
            // The site may act on what friendlyhub says beyond roles, spaces and the tenant.
            $member->extend('onFriendlyHubSignIn', $claims);
        } catch (Throwable $exception) {
            return $this->fail($request, $exception->getMessage());
        }

        $session->set(self::SESSION_SID_KEY, (string) ($claims['sid'] ?? ''));
        Injector::inst()->get(IdentityStore::class)->logIn(
            $member,
            (bool) static::config()->get('remember_login'),
            $request
        );
        return $this->redirect((string) ($pending['back'] ?: Director::baseURL()));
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
            return ['roles' => array_values(Injector::inst()->get(AppRoles::class)->roles())];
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

    private function applyGrants(Member $member, array $roles, array $claims): void
    {
        Injector::inst()->get(AppRoles::class)->apply($member, $roles, $claims);
        $spaces = is_array($claims['spaces'] ?? null) ? array_values(array_filter($claims['spaces'], 'is_string')) : [];
        $all = ($claims['all_spaces'] ?? false) === true;
        Injector::inst()->get(AppSpaces::class)->apply($member, $all, $spaces, $claims);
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
            $this->applyGrants($member, [], array_merge($claims, ['all_spaces' => false, 'spaces' => []]));
        }
    }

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
        $request->getSession()
            ->set('Security.Message.message', $message)
            ->set('Security.Message.type', ValidationResult::TYPE_ERROR)
            ->set('Security.Message.cast', ValidationResult::CAST_TEXT);
        return $this->redirect(Security::login_url());
    }
}
