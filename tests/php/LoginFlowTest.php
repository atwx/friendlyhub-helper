<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tests;

use Atwx\FriendlyHub\App\AppInfo;
use Atwx\FriendlyHub\Control\FriendlyHubController;
use Atwx\FriendlyHub\Oidc\OidcClient;
use Atwx\FriendlyHub\Oidc\OidcException;
use Atwx\FriendlyHub\Oidc\Settings;
use Atwx\FriendlyHub\Roles\AppRoles;
use Atwx\FriendlyHub\Roles\NoAppRoles;
use Atwx\FriendlyHub\Roles\RoleMap;
use Atwx\FriendlyHub\Spaces\AppSpaces;
use Atwx\FriendlyHub\Spaces\NoAppSpaces;
use Atwx\FriendlyHub\Security\MemberProvisioner;
use Atwx\FriendlyHub\Tenancy\AppTenants;
use Atwx\FriendlyHub\Tenancy\NoAppTenants;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\Session;
use SilverStripe\Core\Environment;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\Security\Group;
use SilverStripe\Security\Member;
use SilverStripe\Security\MemberAuthenticator\MemberAuthenticator;
use SilverStripe\Security\Security;

class LoginFlowTest extends SapphireTest
{
    protected $usesDatabase = true;

    protected function setUp(): void
    {
        parent::setUp();
        Environment::setEnv('FRIENDLYHUB_ISSUER', 'https://team.example.org');
        Environment::setEnv('FRIENDLYHUB_CLIENT_ID', 'friendlyplay');
        Environment::setEnv('FRIENDLYHUB_CLIENT_SECRET', 'secret');
        Environment::setEnv('FRIENDLYHUB_TENANT_ID', '7');
        Environment::setEnv('FRIENDLYHUB_REDIRECT_URI', 'https://play.example.org/friendlyhub/callback');
        MemberProvisioner::config()->set('allow_provisioning', true);
        Injector::inst()->registerService(new NoAppTenants(), AppTenants::class);
        Injector::inst()->registerService(new NoAppRoles(), AppRoles::class);
        Injector::inst()->registerService(new NoAppSpaces(), AppSpaces::class);
    }

    public function testSettingsNeedAllValuesAndAnIntegerTenant(): void
    {
        $this->assertSame(7, Settings::fromEnvironment()->tenantID);
        Environment::setEnv('FRIENDLYHUB_TENANT_ID', 'abc');
        $this->assertNull(Settings::fromEnvironment());
    }

    public function testAuthorizationUrlHasPkceStateNonceAndTenant(): void
    {
        $client = new class (Settings::fromEnvironment()) extends OidcClient {
            public function discovery(string $key): string
            {
                return 'https://team.example.org/oidc/authorize';
            }
        };
        $auth = $client->authorization();
        parse_str((string) parse_url($auth['url'], PHP_URL_QUERY), $q);
        $this->assertSame('code', $q['response_type']);
        $this->assertSame('friendlyplay', $q['client_id']);
        $this->assertSame('7', $q['tenant_id']);
        $this->assertSame('S256', $q['code_challenge_method']);
        $this->assertSame('openid profile email', $q['scope']);
        $this->assertSame($auth['state'], $q['state']);
        $this->assertSame($auth['nonce'], $q['nonce']);
        $this->assertSame(
            rtrim(strtr(base64_encode(hash('sha256', $auth['verifier'], true)), '+/', '-_'), '='),
            $q['code_challenge']
        );
    }

    public function testReturnsToTheHostTheSignInStartedOn(): void
    {
        $this->assertSame('/spiele', $this->startedFrom('https://play.example.org/', '/spiele'));
        $this->assertSame('', $this->startedFrom('https://play.example.org/', ''));
        $this->assertSame(
            'https://atw.example.org/spiele',
            $this->startedFrom('https://atw.example.org/', '/spiele')
        );
        $this->assertSame('https://atw.example.org', $this->startedFrom('https://atw.example.org/', ''));
        $this->assertSame(
            'https://atw.example.org',
            $this->startedFrom('https://atw.example.org/', 'https://evil.example/')
        );
    }

    /**
     * Where a sign-in started on this site leads back to.
     */
    private function startedFrom(string $site, string $backURL): string
    {
        Director::config()->set('alternate_base_url', $site);
        Security::setCurrentUser(null);
        $controller = new class extends FriendlyHubController {
            protected function client(Settings $settings): OidcClient
            {
                return new class ($settings) extends OidcClient {
                    public function discovery(string $key): string
                    {
                        return 'https://team.example.org/oidc/authorize';
                    }
                };
            }
        };
        $request = new HTTPRequest('GET', 'friendlyhub/login', ['BackURL' => $backURL]);
        $request->setSession(new Session([]));
        $controller->setRequest($request);
        $controller->login($request);
        return (string) $request->getSession()->get(FriendlyHubController::SESSION_KEY)['back'];
    }

    public function testTenantsEndpointRefusesWithoutAValidToken(): void
    {
        $controller = new FriendlyHubController();
        $response = $controller->tenants(new HTTPRequest('GET', 'friendlyhub/tenants'));
        $this->assertSame(401, $response->getStatusCode());
        $this->assertStringNotContainsString('"tenants"', $response->getBody());

        $request = new HTTPRequest('GET', 'friendlyhub/tenants');
        $request->addHeader('Authorization', 'Basic abc');
        $this->assertSame(401, $controller->tenants($request)->getStatusCode());
    }

    public function testTenantsEndpointListsTheSitesTenantsForAValidToken(): void
    {
        Injector::inst()->registerService(new class implements AppTenants {
            public function currentKey(): ?string
            {
                return 'spielwerk';
            }

            public function tenants(): array
            {
                return [['key' => 'spielwerk', 'title' => 'Spielwerk'], ['key' => 'partner', 'title' => 'Partner']];
            }

            public function lastKey(Member $member): ?string
            {
                return null;
            }

            public function open(string $key, Member $member): bool
            {
                return false;
            }
        }, AppTenants::class);
        $controller = new class extends FriendlyHubController {
            protected function client(Settings $settings): OidcClient
            {
                return new class ($settings) extends OidcClient {
                    public function validateServiceToken(string $jwt, string $purpose): void
                    {
                        if ($jwt !== 'good.token.value' || $purpose !== 'tenant-directory') {
                            throw new OidcException('no');
                        }
                    }
                };
            }
        };
        $request = new HTTPRequest('GET', 'friendlyhub/tenants');
        $request->addHeader('Authorization', 'Bearer good.token.value');
        $response = $controller->tenants($request);
        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame(
            [['key' => 'spielwerk', 'title' => 'Spielwerk'], ['key' => 'partner', 'title' => 'Partner']],
            json_decode($response->getBody(), true)['tenants']
        );

        $request = new HTTPRequest('GET', 'friendlyhub/tenants');
        $request->addHeader('Authorization', 'Bearer bad.token.value');
        $this->assertSame(401, $controller->tenants($request)->getStatusCode());
    }

    public function testNewSubjectCreatesMemberWithoutPassword(): void
    {
        $member = MemberProvisioner::singleton()->memberFor([
            'sub' => 'sub-1', 'email' => 'Neu@Example.org', 'given_name' => 'Nina', 'family_name' => 'Neu',
        ]);
        $this->assertSame('neu@example.org', $member->Email);
        $this->assertSame('Nina', $member->FirstName);
        $this->assertSame('sub-1', $member->FriendlyHubSubject);
        $stored = Member::get()->byID($member->ID);
        $this->assertFalse((new MemberAuthenticator())->checkPassword($stored, '')->isValid());
        $this->assertFalse((new MemberAuthenticator())->checkPassword($stored, 'password')->isValid());
    }

    public function testKnownSubjectIsFoundBySubNotEmail(): void
    {
        $first = MemberProvisioner::singleton()->memberFor(['sub' => 'sub-2', 'email' => 'a@example.org']);
        $again = MemberProvisioner::singleton()->memberFor(['sub' => 'sub-2', 'email' => 'changed@example.org']);
        $this->assertSame((int) $first->ID, (int) $again->ID);
        $this->assertSame('a@example.org', $again->Email);
    }

    public function testEmailOfExistingLocalMemberIsNeverTakenOver(): void
    {
        Member::create(['Email' => 'taken@example.org'])->write();
        $this->expectException(OidcException::class);
        MemberProvisioner::singleton()->memberFor(['sub' => 'sub-3', 'email' => 'taken@example.org']);
    }

    public function testProvisioningCanBeSwitchedOff(): void
    {
        MemberProvisioner::config()->set('allow_provisioning', false);
        $this->expectException(OidcException::class);
        MemberProvisioner::singleton()->memberFor(['sub' => 'sub-4', 'email' => 'x@example.org']);
    }

    public function testLockedOutMemberCannotSignIn(): void
    {
        $member = MemberProvisioner::singleton()->memberFor(['sub' => 'sub-5', 'email' => 'l@example.org']);
        $member->LockedOutUntil = date('Y-m-d H:i:s', time() + 3600);
        $member->write();
        $this->expectException(OidcException::class);
        MemberProvisioner::singleton()->memberFor(['sub' => 'sub-5']);
    }

    private function runCallback(array $session, array $query, array $claims, ?bool &$called = null): array
    {
        $called = false;
        $controller = new class ($claims, $called) extends FriendlyHubController {
            public function __construct(private array $claims, private ?bool &$called)
            {
                parent::__construct();
            }

            protected function client(Settings $settings): OidcClient
            {
                $claims = $this->claims;
                $called = &$this->called;
                return new class ($settings, $claims, $called) extends OidcClient {
                    public function __construct(Settings $s, private array $claims, private ?bool &$called)
                    {
                        parent::__construct($s);
                    }

                    public function claimsForCode(string $code, string $codeVerifier, string $nonce, ?string $appTenantKey = null): array
                    {
                        $this->called = true;
                        return $this->claims;
                    }
                };
            }
        };
        $request = new HTTPRequest('GET', 'friendlyhub/callback', $query);
        $store = new Session([]);
        foreach ($session as $key => $value) {
            $store->set($key, $value);
        }
        $request->setSession($store);
        $response = $controller->callback($request);
        return [$response, $request->getSession()];
    }

    public function testCallbackLogsInAndReturnsToLocalPage(): void
    {
        [$response, $session] = $this->runCallback(
            [FriendlyHubController::SESSION_KEY => [
                'state' => 'st', 'nonce' => 'no', 'verifier' => 'v', 'back' => '/spiele', 'expires' => time() + 60,
            ]],
            ['state' => 'st', 'code' => 'c'],
            ['sub' => 'sub-6', 'email' => 'in@example.org', 'sid' => 'sid-1']
        );
        $this->assertStringEndsWith('/spiele', (string) $response->getHeader('Location'));
        $this->assertSame('in@example.org', Member::get()->filter('FriendlyHubSubject', 'sub-6')->first()->Email);
        $this->assertSame('sid-1', $session->get(FriendlyHubController::SESSION_SID_KEY));
        $this->assertNull($session->get(FriendlyHubController::SESSION_KEY), 'a started login is single-use');
    }

    public function testCallbackRejectsWrongStateWithoutExchangingTheCode(): void
    {
        [$response] = $this->runCallback(
            [FriendlyHubController::SESSION_KEY => [
                'state' => 'st', 'nonce' => 'no', 'verifier' => 'v', 'back' => '', 'expires' => time() + 60,
            ]],
            ['state' => 'forged', 'code' => 'c'],
            ['sub' => 'sub-7', 'email' => 'no@example.org'],
            $called
        );
        $this->assertFalse($called);
        $this->assertStringContainsString('Security/login', (string) $response->getHeader('Location'));
        $this->assertNull(Member::get()->filter('FriendlyHubSubject', 'sub-7')->first());
    }

    public function testCallbackRejectsExpiredAndMissingLogin(): void
    {
        [$expired] = $this->runCallback(
            [FriendlyHubController::SESSION_KEY => ['state' => 'st', 'nonce' => 'n', 'verifier' => 'v', 'back' => '', 'expires' => time() - 1]],
            ['state' => 'st', 'code' => 'c'],
            ['sub' => 'sub-8', 'email' => 'e@example.org'],
            $calledExpired
        );
        [$none] = $this->runCallback([], ['state' => 'st', 'code' => 'c'], ['sub' => 'sub-8', 'email' => 'e@example.org'], $calledNone);
        $this->assertFalse($calledExpired);
        $this->assertFalse($calledNone);
        $this->assertStringContainsString('Security/login', (string) $expired->getHeader('Location'));
        $this->assertStringContainsString('Security/login', (string) $none->getHeader('Location'));
        $this->assertNull(Member::get()->filter('FriendlyHubSubject', 'sub-8')->first());
    }

    public function testExternalBackUrlFallsBackToStartPage(): void
    {
        [$response] = $this->runCallback(
            [FriendlyHubController::SESSION_KEY => [
                'state' => 'st', 'nonce' => 'no', 'verifier' => 'v', 'back' => '', 'expires' => time() + 60,
            ]],
            ['state' => 'st', 'code' => 'c'],
            ['sub' => 'sub-9', 'email' => 'f@example.org']
        );
        $this->assertNotSame('https://evil.example/', $response->getHeader('Location'));
        $controller = new class extends FriendlyHubController {
            public function check(string $url): string
            {
                return $this->safeBackURL($url);
            }
        };
        $this->assertSame('', $controller->check('https://evil.example/'));
        $this->assertSame('', $controller->check('//evil.example/'));
        $this->assertSame('/spiele', $controller->check('/spiele'));
    }

    private function useRoleMap(): void
    {
        foreach (['content-authors', 'shop-managers', 'local-team'] as $code) {
            Group::create(['Title' => $code, 'Code' => $code])->write();
        }
        RoleMap::config()->set('roles', [
            'redaktion' => ['title' => 'Redaktion', 'group' => 'content-authors'],
            'shop' => ['title' => 'Shop-Verwaltung', 'group' => 'shop-managers'],
        ]);
        Injector::inst()->registerService(RoleMap::create(), AppRoles::class);
    }

    private function pendingLogin(): array
    {
        return [FriendlyHubController::SESSION_KEY => [
            'state' => 'st', 'nonce' => 'no', 'verifier' => 'v', 'back' => '', 'expires' => time() + 60,
        ]];
    }

    private function groupCodes(Member $member): array
    {
        $codes = Member::get()->byID($member->ID)->Groups()->column('Code');
        sort($codes);
        return $codes;
    }

    public function testRolesAndSpacesEndpointsAnswerOnlyWithTheirOwnPurpose(): void
    {
        $this->useRoleMap();
        Injector::inst()->registerService(new class extends NoAppSpaces {
            public function spaces(): array
            {
                return [['key' => 'quiz', 'title' => 'Quiz', 'tenant' => 'spielwerk']];
            }
        }, AppSpaces::class);
        $controller = new class extends FriendlyHubController {
            public ?string $purpose = null;

            protected function client(Settings $settings): OidcClient
            {
                $outer = $this;
                return new class ($settings, $outer) extends OidcClient {
                    public function __construct(Settings $s, private object $outer)
                    {
                        parent::__construct($s);
                    }

                    public function validateServiceToken(string $jwt, string $purpose): void
                    {
                        if ($purpose !== $this->outer->purpose) {
                            throw new OidcException('wrong purpose');
                        }
                    }
                };
            }
        };
        $request = new HTTPRequest('GET', 'friendlyhub/roles');
        $request->addHeader('Authorization', 'Bearer a.b.c');

        $controller->purpose = 'tenant-directory';
        $this->assertSame(401, $controller->roles($request)->getStatusCode());
        $this->assertSame(401, $controller->spaces($request)->getStatusCode());

        $controller->purpose = 'role-directory';
        FriendlyHubController::config()->set('single_role', false);
        $response = $controller->roles($request);
        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame([
            ['key' => 'redaktion', 'title' => 'Redaktion', 'admin' => false],
            ['key' => 'shop', 'title' => 'Shop-Verwaltung', 'admin' => false],
        ], json_decode($response->getBody(), true)['roles']);
        $this->assertFalse(json_decode($response->getBody(), true)['single_role']);
        FriendlyHubController::config()->set('single_role', true);
        $this->assertTrue(json_decode($controller->roles($request)->getBody(), true)['single_role']);

        $controller->purpose = 'space-directory';
        $this->assertSame(
            [['key' => 'quiz', 'title' => 'Quiz', 'tenant' => 'spielwerk']],
            json_decode($controller->spaces($request)->getBody(), true)['spaces']
        );
    }

    public function testRoleMapPutsMemberExactlyIntoTheGroupsOfItsRoles(): void
    {
        $this->useRoleMap();
        $member = Member::create(['Email' => 'rolle@example.org']);
        $member->write();
        $member->Groups()->add(Group::get()->filter('Code', 'local-team')->first());
        $member->Groups()->add(Group::get()->filter('Code', 'shop-managers')->first());

        RoleMap::singleton()->apply($member, ['redaktion', 'unbekannt'], []);
        $this->assertSame(['content-authors', 'local-team'], $this->groupCodes($member), 'local groups stay untouched');

        RoleMap::singleton()->apply($member, [], []);
        $this->assertSame(['local-team'], $this->groupCodes($member));
    }

    public function testAdminGroupOnlyForARoleMarkedAdmin(): void
    {
        $admins = Group::create(['Title' => 'Admins', 'Code' => 'administrators']);
        $admins->write();
        $admins->Permissions()->add(\SilverStripe\Security\Permission::create(['Code' => 'ADMIN']));
        $child = Group::create(['Title' => 'Unter Admins', 'Code' => 'harmless', 'ParentID' => $admins->ID]);
        $child->write();
        RoleMap::config()->set('roles', [
            'administration' => ['title' => 'Administration', 'group' => 'administrators', 'admin' => true],
            'harmlos' => ['title' => 'Harmlos', 'group' => 'harmless'],
        ]);
        $member = Member::create(['Email' => 'admin-rolle@example.org']);
        $member->write();

        RoleMap::singleton()->apply($member, ['harmlos'], []);
        $this->assertSame([], $this->groupCodes($member), 'a group inheriting ADMIN needs admin: true');

        // As in a real sign-in: nobody is signed in yet (the test runs as an administrator otherwise).
        $this->logOut();
        RoleMap::singleton()->apply($member, ['administration'], []);
        $this->assertSame(['administrators'], $this->groupCodes($member));
    }

    public function testSignInNeedsARoleOnceTheSiteOffersRoles(): void
    {
        $this->useRoleMap();
        [$response] = $this->runCallback($this->pendingLogin(), ['state' => 'st', 'code' => 'c'], [
            'sub' => 'sub-r1', 'email' => 'ohne@example.org',
        ]);
        $this->assertStringContainsString('Security/login', (string) $response->getHeader('Location'));
        $this->assertNull(Member::get()->filter('FriendlyHubSubject', 'sub-r1')->first(), 'no member without a role');

        $this->runCallback($this->pendingLogin(), ['state' => 'st', 'code' => 'c'], [
            'sub' => 'sub-r1', 'email' => 'ohne@example.org', 'roles' => ['redaktion', 'fremd'],
        ]);
        $member = Member::get()->filter('FriendlyHubSubject', 'sub-r1')->first();
        $this->assertSame(['content-authors'], $this->groupCodes($member));
    }

    public function testLosingEveryRoleTakesTheGroupsAwayAndRefuses(): void
    {
        $this->useRoleMap();
        $this->runCallback($this->pendingLogin(), ['state' => 'st', 'code' => 'c'], [
            'sub' => 'sub-r2', 'email' => 'weg@example.org', 'roles' => ['shop'],
        ]);
        $member = Member::get()->filter('FriendlyHubSubject', 'sub-r2')->first();
        $this->assertSame(['shop-managers'], $this->groupCodes($member));

        [$response, $session] = $this->runCallback($this->pendingLogin(), ['state' => 'st', 'code' => 'c'], [
            'sub' => 'sub-r2', 'email' => 'weg@example.org', 'roles' => [], 'sid' => 'sid-r2',
        ]);
        $this->assertStringContainsString('Security/login', (string) $response->getHeader('Location'));
        $this->assertNull($session->get(FriendlyHubController::SESSION_SID_KEY));
        $this->assertSame([], $this->groupCodes($member));
    }

    public function testSpacesOfTheSignInAreHandedToTheSite(): void
    {
        $spaces = new class extends NoAppSpaces {
            public array $calls = [];

            public function apply(Member $member, bool $all, array $spaces, array $claims): void
            {
                $this->calls[] = [$all, $spaces];
            }
        };
        Injector::inst()->registerService($spaces, AppSpaces::class);
        $this->runCallback($this->pendingLogin(), ['state' => 'st', 'code' => 'c'], [
            'sub' => 'sub-s1', 'email' => 's1@example.org', 'spaces' => ['quiz', 7, 'memo'],
        ]);
        $this->runCallback($this->pendingLogin(), ['state' => 'st', 'code' => 'c'], [
            'sub' => 'sub-s1', 'email' => 's1@example.org', 'all_spaces' => true,
        ]);
        $this->assertSame([[false, ['quiz', 'memo']], [true, []]], $spaces->calls);
    }

    public function testAppEndpointTellsIconAndDescriptionAsAbsoluteAddresses(): void
    {
        AppInfo::config()->set('icon', '/icons/icon.svg');
        AppInfo::config()->set('description', 'Bestenlisten für Spiele');
        $controller = new class extends FriendlyHubController {
            protected function client(Settings $settings): OidcClient
            {
                return new class ($settings) extends OidcClient {
                    public function validateServiceToken(string $jwt, string $purpose): void
                    {
                        if ($purpose !== 'app-info') {
                            throw new OidcException('wrong purpose');
                        }
                    }
                };
            }
        };
        $request = new HTTPRequest('GET', 'friendlyhub/app');
        $request->addHeader('Authorization', 'Bearer a.b.c');
        $info = json_decode($controller->app($request)->getBody(), true)['app'];
        $this->assertSame('Bestenlisten für Spiele', $info['description']);
        $this->assertStringStartsWith('http', $info['icon']);
        $this->assertStringEndsWith('/icons/icon.svg', $info['icon']);

        AppInfo::config()->set('icon', 'https://cdn.example.org/play.svg');
        $this->assertSame('https://cdn.example.org/play.svg', AppInfo::singleton()->info()['icon']);
        $this->assertSame(401, $controller->app(new HTTPRequest('GET', 'friendlyhub/app'))->getStatusCode());
    }

    public function testLoginOfSomeoneAlreadySignedInGoesStraightOn(): void
    {
        $member = Member::create(['Email' => 'da@example.org']);
        $member->write();
        $this->logInAs($member);
        $controller = new FriendlyHubController();
        $request = new HTTPRequest('GET', 'friendlyhub/login', ['BackURL' => '/spiele']);
        $request->setSession(new Session([]));
        $controller->setRequest($request);
        $response = $controller->login($request);
        $this->assertStringEndsWith('/spiele', (string) $response->getHeader('Location'));
        $this->assertNull($request->getSession()->get(FriendlyHubController::SESSION_KEY), 'no sign-in started');
    }

    public function testAppInfoNamesTheLoginAddress(): void
    {
        $this->assertStringEndsWith('/friendlyhub/login', AppInfo::singleton()->info()['login']);
    }
}
