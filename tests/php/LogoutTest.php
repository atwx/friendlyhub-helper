<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tests;

use Atwx\FriendlyHub\Control\FriendlyHubController;
use Atwx\FriendlyHub\Control\SessionMiddleware;
use Atwx\FriendlyHub\Model\FriendlyHubSession;
use Atwx\FriendlyHub\Oidc\OidcClient;
use Atwx\FriendlyHub\Oidc\OidcException;
use Atwx\FriendlyHub\Oidc\Settings;
use Atwx\FriendlyHub\Roles\AppRoles;
use Atwx\FriendlyHub\Roles\TenantScopedRoles;
use Atwx\FriendlyHub\Security\NetworkLogoutExtension;
use Atwx\FriendlyHub\Spaces\AppSpaces;
use Atwx\FriendlyHub\Spaces\NoAppSpaces;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Control\HTTPResponse_Exception;
use SilverStripe\Control\Session;
use SilverStripe\Core\Environment;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\Security\Member;
use SilverStripe\Security\MemberAuthenticator\LogoutHandler;
use SilverStripe\Security\RememberLoginHash;
use SilverStripe\Security\Security;

/**
 * An OidcClient that knows friendlyhub's end_session_endpoint without asking.
 */
class LogoutTestClient extends OidcClient
{
    public function discovery(string $key): string
    {
        return 'https://hub.example.org/oidc/' . ($key === 'end_session_endpoint' ? 'logout' : $key);
    }
}

/**
 * Roles that record what was kept (TenantScopedRoles) or applied.
 */
class LogoutTestRoles implements TenantScopedRoles
{
    public array $calls = [];

    public function roles(): array
    {
        return [['key' => 'viewer', 'title' => 'Viewer']];
    }

    public function apply(Member $member, array $roles, array $claims): void
    {
        $this->calls[] = ['apply', $roles];
    }

    public function keepOnly(Member $member, array $keys, ?array $managed = null): void
    {
        $this->calls[] = ['keepOnly', $keys];
    }
}

class LogoutTest extends SapphireTest
{
    protected $usesDatabase = true;

    protected function setUp(): void
    {
        parent::setUp();
        Environment::setEnv('FRIENDLYHUB_ISSUER', 'https://hub.example.org');
        Environment::setEnv('FRIENDLYHUB_CLIENT_ID', 'friendlyplay');
        Environment::setEnv('FRIENDLYHUB_CLIENT_SECRET', 'secret');
        Environment::setEnv('FRIENDLYHUB_TENANT_ID', '7');
        Injector::inst()->registerService(new NoAppSpaces(), AppSpaces::class);
    }

    private function member(string $sub): Member
    {
        $member = Member::create(['Email' => $sub . '@example.org', 'FriendlyHubSubject' => $sub]);
        $member->write();
        return $member;
    }

    /**
     * Posts a logout token whose (already "verified") claims are given.
     */
    private function backchannel(?array $claims): HTTPResponse
    {
        $controller = new class ($claims) extends FriendlyHubController {
            public function __construct(private ?array $claims)
            {
                parent::__construct();
            }

            protected function client(Settings $settings): OidcClient
            {
                $claims = $this->claims;
                return new class ($settings, $claims) extends OidcClient {
                    public function __construct(Settings $s, private ?array $claims)
                    {
                        parent::__construct($s);
                    }

                    public function validateLogoutToken(string $jwt): array
                    {
                        if ($this->claims === null) {
                            throw new OidcException('bad token');
                        }
                        return $this->claims;
                    }
                };
            }
        };
        $request = new HTTPRequest('POST', 'friendlyhub/backchannel', [], ['logout_token' => 'a.b.c']);
        return $controller->backchannel($request);
    }

    public function testABackChannelLogoutEndsTheSessionAndClearsRememberMe(): void
    {
        $member = $this->member('sub-l1');
        FriendlyHubSession::start($member, 'sid-1');
        FriendlyHubSession::start($member, 'sid-2');
        RememberLoginHash::create(['MemberID' => $member->ID, 'DeviceID' => 'd', 'Hash' => 'h'])->write();

        $this->assertSame(400, $this->backchannel(null)->getStatusCode(), 'an invalid token changes nothing');
        $this->assertFalse(FriendlyHubSession::isRevoked('sid-1', (int) $member->ID));

        $this->assertSame(200, $this->backchannel(['sub' => 'sub-l1', 'sid' => 'sid-1'])->getStatusCode());
        $this->assertTrue(FriendlyHubSession::isRevoked('sid-1', (int) $member->ID));
        $this->assertFalse(FriendlyHubSession::isRevoked('sid-2', (int) $member->ID), 'only the session named');
        $this->assertSame(0, RememberLoginHash::get()->filter('MemberID', $member->ID)->count());

        $this->assertSame(200, $this->backchannel(['sub' => 'unknown', 'sid' => 'x'])->getStatusCode());
    }

    public function testTakenAwayAccessTakesAwayWhatFriendlyHubGave(): void
    {
        $roles = new LogoutTestRoles();
        Injector::inst()->registerService($roles, AppRoles::class);
        $member = $this->member('sub-l2');
        FriendlyHubSession::start($member, 'sid-a');
        FriendlyHubSession::start($member, 'sid-b');

        $this->backchannel(['sub' => 'sub-l2', 'sid' => 'sid-a', 'access_changed' => true, 'has_access' => true, 'all_app_tenants' => ['atw']]);
        $this->assertSame([['keepOnly', ['atw']]], $roles->calls, 'access left: only tenants no longer named go');
        $this->assertTrue(FriendlyHubSession::isRevoked('sid-b', (int) $member->ID), 'every sign-in of the person ends');

        $roles->calls = [];
        $this->backchannel(['sub' => 'sub-l2', 'access_changed' => true, 'has_access' => false, 'all_app_tenants' => []]);
        $this->assertSame([['keepOnly', []]], $roles->calls, 'no access left: everything goes');

        $roles->calls = [];
        $this->backchannel(['sub' => 'sub-l2', 'sid' => 'sid-a']);
        $this->assertSame([], $roles->calls, 'a plain sign-out takes nothing away');
    }

    private function signedInRequest(Member $member, string $sid, int $at, bool $remember, string $method = 'GET'): HTTPRequest
    {
        $request = new HTTPRequest($method, 'spiele');
        $request->setSession(new Session([]));
        $request->getSession()->set(FriendlyHubController::SESSION_SID_KEY, $sid);
        $request->getSession()->set(FriendlyHubController::SESSION_SIGNED_IN_KEY, ['at' => $at, 'remember' => $remember]);
        Security::setCurrentUser($member);
        return $request;
    }

    private function through(HTTPRequest $request): HTTPResponse
    {
        return (new SessionMiddleware())->process($request, static fn () => HTTPResponse::create('page', 200));
    }

    public function testTheMiddlewareSignsOutWhatFriendlyHubEnded(): void
    {
        $member = $this->member('sub-l3');
        FriendlyHubSession::start($member, 'sid-m');

        $this->assertSame(200, $this->through($this->signedInRequest($member, 'sid-m', time(), false))->getStatusCode());
        $this->assertNotNull(Security::getCurrentUser());

        FriendlyHubSession::revoke($member, 'sid-m');
        $request = $this->signedInRequest($member, 'sid-m', time(), false);
        $this->through($request);
        $this->assertNull(Security::getCurrentUser());
        $this->assertNull($request->getSession()->get(FriendlyHubController::SESSION_SID_KEY));
    }

    public function testAfterEightHoursPagesGoThroughTheSignInAgainUnlessRemembered(): void
    {
        $member = $this->member('sub-l4');
        FriendlyHubSession::start($member, 'sid-t');
        $old = time() - 9 * 3600;

        $response = $this->through($this->signedInRequest($member, 'sid-t', $old, false));
        $this->assertSame(302, $response->getStatusCode());
        $this->assertStringContainsString('friendlyhub/login?BackURL=%2Fspiele', (string) $response->getHeader('Location'));
        $this->assertNull(Security::getCurrentUser());

        $this->through($this->signedInRequest($member, 'sid-t', $old, false, 'POST'));
        $this->assertNull(Security::getCurrentUser(), 'other requests are only signed out');

        $this->assertSame(200, $this->through($this->signedInRequest($member, 'sid-t', $old, true))->getStatusCode());
        $this->assertNotNull(Security::getCurrentUser(), 'chosen to stay signed in');
    }

    public function testSigningOutHereSignsOutAtFriendlyHub(): void
    {
        Injector::inst()->load([OidcClient::class => ['class' => LogoutTestClient::class]]);
        $member = $this->member('sub-l5');
        $request = $this->signedInRequest($member, 'sid-x', time(), false);
        $request->getSession()->set(FriendlyHubController::SESSION_ID_TOKEN_KEY, 'id.token.hint');
        $handler = LogoutHandler::create('Security/logout', null);
        $handler->setRequest($request);
        $extension = new NetworkLogoutExtension();
        $extension->setOwner($handler);

        $method = new \ReflectionMethod($extension, 'beforeLogout');
        $method->invoke($extension);
        $this->assertNull($request->getSession()->get(FriendlyHubController::SESSION_SID_KEY));
        try {
            (new \ReflectionMethod($extension, 'afterLogout'))->invoke($extension);
            $this->fail('no redirect to friendlyhub');
        } catch (HTTPResponse_Exception $exception) {
            $location = (string) $exception->getResponse()->getHeader('Location');
            $this->assertStringStartsWith('https://hub.example.org/oidc/logout?', $location);
            parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
            $this->assertSame('id.token.hint', $query['id_token_hint']);
            $this->assertSame('friendlyplay', $query['client_id']);
            $this->assertNotEmpty($query['post_logout_redirect_uri']);
        }
    }

    public function testTheLoginLinkCarriesTheChoiceToStaySignedIn(): void
    {
        $this->assertStringEndsWith('friendlyhub/login?BackURL=%2Fa&Remember=1', FriendlyHubController::loginLink('/a', true));
        $this->assertStringEndsWith('friendlyhub/login', FriendlyHubController::loginLink());
    }

    public function testANewSignInInAnEndedSessionCountsAgainSoThereIsNoLoop(): void
    {
        $member = $this->member('sub-l6');
        FriendlyHubSession::start($member, 'sid-again');
        // Other roles in friendlyhub: the app session ends so that the next sign-in brings them ...
        $this->backchannel(['sub' => 'sub-l6', 'sid' => 'sid-again']);
        $this->assertTrue(FriendlyHubSession::isRevoked('sid-again', (int) $member->ID));
        // ... which comes in the same friendlyhub session.
        FriendlyHubSession::start($member, 'sid-again');
        $this->assertFalse(FriendlyHubSession::isRevoked('sid-again', (int) $member->ID));
        $this->assertSame(200, $this->through($this->signedInRequest($member, 'sid-again', time(), false))->getStatusCode());
        $this->assertNotNull(Security::getCurrentUser(), 'stays signed in');
    }
}
