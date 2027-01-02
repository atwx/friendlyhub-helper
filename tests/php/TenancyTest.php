<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tests;

use Atwx\FriendlyHub\Control\FriendlyHubController;
use Atwx\FriendlyHub\Oidc\Http;
use Atwx\FriendlyHub\Oidc\OidcClient;
use Atwx\FriendlyHub\Oidc\Settings;
use Atwx\FriendlyHub\Roles\AppRoles;
use SilverStripe\Core\Environment;
use Atwx\FriendlyHub\Roles\TenancyRoles;
use Atwx\FriendlyHub\Tenancy\TenancyAppTenants;
use Atwx\FriendlyHub\Tenancy\TenantChooser;
use Atwx\FriendlyHub\Tenancy\AppTenants;
use Atwx\Tenancy\Model\Tenant;
use Atwx\Tenancy\Model\TenantMembership;
use Atwx\Tenancy\Resolver\SessionStrategy;
use Atwx\Tenancy\TenantScope;
use SilverStripe\Control\Controller;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\Session;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\Security\Group;
use SilverStripe\Security\Member;
use SilverStripe\Security\Permission;

/**
 * The ready-made implementations for sites built on atwx/silverstripe-tenancy (skipped without it).
 */
class TenancyTest extends SapphireTest
{
    protected $usesDatabase = true;

    protected function setUp(): void
    {
        if (!class_exists(Tenant::class)) {
            $this->markTestSkipped('atwx/silverstripe-tenancy is not installed.');
        }
        parent::setUp();
        // The roles of the tests, whatever the site configures.
        TenantMembership::config()->set('roles', ['owner' => 'Verwaltung', 'editor' => 'Bearbeitung', 'viewer' => 'Nur lesen']);
        TenancyRoles::config()->set('ranking', ['owner', 'editor', 'viewer']);
    }

    private function tenant(string $slug, bool $active = true): Tenant
    {
        $tenant = Tenant::create(['Title' => strtoupper($slug), 'Slug' => $slug, 'Active' => $active]);
        $tenant->write();
        return $tenant;
    }

    private function member(): Member
    {
        $member = Member::create(['Email' => 'rolle-' . uniqid() . '@example.org']);
        $member->write();
        return $member;
    }

    private function role(Tenant $tenant, Member $member): ?string
    {
        return TenantScope::withoutScope(fn () => TenantMembership::get()->filter([
            'TenantID' => (int) $tenant->ID,
            'MemberID' => (int) $member->ID,
        ])->first()?->Role);
    }

    public function testTheStrongestRoleWinsAndNoRoleTakesTheMembershipAway(): void
    {
        $atw = $this->tenant('atw');
        $other = $this->tenant('other');
        $member = $this->member();
        $roles = TenancyRoles::singleton();

        $roles->apply($member, ['viewer', 'editor'], ['app_tenant' => 'atw']);
        $this->assertSame('editor', $this->role($atw, $member));
        $this->assertNull($this->role($other, $member), 'only the tenant of the sign-in');

        $roles->apply($member, ['viewer'], ['app_tenant' => 'atw']);
        $this->assertSame('viewer', $this->role($atw, $member), 'friendlyhub has the last word, also downwards');

        $roles->apply($member, [], ['app_tenant' => 'atw']);
        $this->assertNull($this->role($atw, $member));
    }

    public function testRolesFollowTheConfiguredRanking(): void
    {
        $this->assertSame(['owner', 'editor', 'viewer'], array_column(TenancyRoles::singleton()->roles(), 'key'));
        TenancyRoles::config()->set('ranking', ['viewer', 'owner', 'unknown']);
        $this->assertSame('viewer', TenancyRoles::singleton()->strongest(['owner', 'viewer']));
        $this->assertSame(['viewer', 'owner'], array_column(TenancyRoles::singleton()->roles(), 'key'));
    }

    public function testASignInOpensItsTenantInTheSession(): void
    {
        $atw = $this->tenant('atw');
        $nexum = $this->tenant('nexum');
        $member = $this->member();
        TenancyRoles::singleton()->apply($member, ['viewer'], ['app_tenants' => ['atw', 'nexum']]);
        Injector::inst()->registerService(new TenancyAppTenants(), AppTenants::class);

        $controller = new Controller();
        $request = new HTTPRequest('GET', '/');
        $request->setSession(new Session([]));
        $controller->setRequest($request);
        $controller->pushCurrent();
        try {
            $chooser = TenantChooser::singleton();
            $this->assertSame('atw', $chooser->open($member, ['app_tenants' => ['nexum', 'atw']]), 'first by name');
            $this->assertSame((int) $atw->ID, (int) $request->getSession()->get(SessionStrategy::SESSION_KEY));

            $this->assertSame('nexum', $chooser->open($member, ['app_tenant' => 'nexum']));
            $this->assertSame('nexum', (new TenancyAppTenants())->lastKey($member));
            $this->assertSame('nexum', $chooser->open($member, ['app_tenants' => ['nexum', 'atw']]), 'the last used one');

            $foreign = $this->tenant('foreign');
            $this->assertFalse((new TenancyAppTenants())->open('foreign', $member), 'never a tenant without membership');
            $this->assertNotSame((int) $foreign->ID, (int) $request->getSession()->get(SessionStrategy::SESSION_KEY));
        } finally {
            $controller->popCurrent();
        }
    }

    /**
     * The callback of a sign-in of friendlyhub's platform staff at "ljr", with the access of their own tenant "atw".
     */
    private function platformCallback(string $subject): Session
    {
        foreach ([
            'FRIENDLYHUB_ISSUER' => 'https://team.example.org',
            'FRIENDLYHUB_CLIENT_ID' => 'friendlydesk',
            'FRIENDLYHUB_CLIENT_SECRET' => 'secret',
            'FRIENDLYHUB_REDIRECT_URI' => 'https://desk.example.org/friendlyhub/callback',
        ] as $name => $value) {
            Environment::setEnv($name, $value);
        }
        Injector::inst()->registerService(new TenancyAppTenants(), AppTenants::class);
        Injector::inst()->registerService(new TenancyRoles(), AppRoles::class);
        $controller = new class extends FriendlyHubController {
            public string $subject = '';

            protected function client(Settings $settings): OidcClient
            {
                $client = new class ($settings) extends OidcClient {
                    public string $subject = '';

                    public function claimsForCode(string $code, string $codeVerifier, string $nonce, ?string $appTenantKey = null): array
                    {
                        return [
                            'sub' => $this->subject, 'email' => $this->subject . '@example.org', 'sid' => 's',
                            'app_tenant' => 'ljr', 'platform_sign_in' => true, 'app_tenants' => ['atw'],
                            'all_app_tenants' => ['atw'], 'managed_app_tenants' => ['atw', 'ljr'], 'roles' => ['owner'],
                        ];
                    }
                };
                $client->subject = $this->subject;
                return $client;
            }
        };
        $controller->subject = $subject;
        $request = new HTTPRequest('GET', 'friendlyhub/callback', ['state' => 'st', 'code' => 'c']);
        $session = new Session([]);
        $session->set(FriendlyHubController::SESSION_KEY, [
            'state' => 'st', 'nonce' => 'no', 'verifier' => 'v', 'app_tenant' => 'ljr', 'back' => '', 'expires' => time() + 60,
        ]);
        $request->setSession($session);
        $controller->setRequest($request);
        $controller->pushCurrent();
        try {
            $controller->callback($request);
        } finally {
            $controller->popCurrent();
        }
        return $session;
    }

    public function testPlatformStaffOpenACustomersTenantWithoutBecomingAMember(): void
    {
        $atw = $this->tenant('atw');
        $ljr = $this->tenant('ljr');
        $staff = $this->member();
        $staff->FriendlyHubSubject = 'sub-staff';
        $staff->write();
        $group = Group::create(['Title' => 'Staff']);
        $group->write();
        $group->Members()->add($staff);
        Permission::grant((int) $group->ID, Tenant::PERMISSION_ALL);

        $session = $this->platformCallback('sub-staff');

        $this->assertSame('s', $session->get(FriendlyHubController::SESSION_SID_KEY), 'signed in');
        $this->assertSame((int) $ljr->ID, (int) $session->get(SessionStrategy::SESSION_KEY));
        $this->assertSame('owner', $this->role($atw, $staff));
        $this->assertNull($this->role($ljr, $staff));
    }

    public function testPlatformStaffWithoutThePermissionHereAreRefused(): void
    {
        $this->tenant('atw');
        $ljr = $this->tenant('ljr');

        $session = $this->platformCallback('sub-other');

        $this->assertNull($session->get(FriendlyHubController::SESSION_SID_KEY), 'not signed in');
        $this->assertNotEmpty($session->get('Security.Message.message'));
        $member = Member::get()->filter('FriendlyHubSubject', 'sub-other')->first();
        $this->assertNull($this->role($ljr, $member));
    }

    public function testMembershipsInTenantsFriendlyHubNoLongerNamesAreTakenAway(): void
    {
        $atw = $this->tenant('atw');
        $nexum = $this->tenant('nexum');
        $member = $this->member();
        $roles = TenancyRoles::singleton();
        $roles->apply($member, ['viewer'], ['app_tenant' => 'nexum']);
        $roles->apply($member, ['editor'], ['app_tenant' => 'atw']);
        $this->assertSame('viewer', $this->role($nexum, $member));

        $roles->apply($member, ['editor'], ['app_tenant' => 'atw', 'all_app_tenants' => ['atw', 'nexum']]);
        $this->assertSame('viewer', $this->role($nexum, $member), 'still named: kept with its own role');

        $roles->apply($member, ['editor'], ['app_tenant' => 'atw', 'all_app_tenants' => ['atw']]);
        $this->assertNull($this->role($nexum, $member), 'no longer named: taken away');
        $this->assertSame('editor', $this->role($atw, $member));
    }

    public function testOnlyTenantsFriendlyHubManagesAreTakenAway(): void
    {
        $atw = $this->tenant('atw');
        $own = $this->tenant('eigener');
        $member = $this->member();
        $roles = TenancyRoles::singleton();
        $roles->apply($member, ['viewer'], ['app_tenant' => 'atw']);
        $roles->apply($member, ['owner'], ['app_tenant' => 'eigener']);

        // "eigener" was created on the site and is not assigned in friendlyhub (yet): it stays.
        $roles->apply($member, ['viewer'], ['app_tenant' => 'atw', 'all_app_tenants' => ['atw'], 'managed_app_tenants' => ['atw']]);
        $this->assertSame('owner', $this->role($own, $member));

        // Assigned, but no longer named for the person: it goes.
        $roles->apply($member, ['viewer'], ['app_tenant' => 'atw', 'all_app_tenants' => ['atw'], 'managed_app_tenants' => ['atw', 'eigener']]);
        $this->assertNull($this->role($own, $member));
        $this->assertSame('viewer', $this->role($atw, $member));
    }

    public function testAdminRolesAreReportedAsSuch(): void
    {
        TenancyRoles::config()->set('admin_roles', ['owner']);
        $roles = array_column(TenancyRoles::singleton()->roles(), 'admin', 'key');
        $this->assertSame(['owner' => true, 'editor' => false, 'viewer' => false], $roles);
    }

    public function testATenantCreatedWhileSignedInWithFriendlyHubIsReported(): void
    {
        Environment::setEnv('FRIENDLYHUB_ISSUER', 'https://hub.example.org');
        Environment::setEnv('FRIENDLYHUB_CLIENT_ID', 'friendlyplay');
        Environment::setEnv('FRIENDLYHUB_CLIENT_SECRET', 'secret');
        Environment::setEnv('FRIENDLYHUB_TENANT_ID', '');
        Injector::inst()->load([OidcClient::class => ['class' => LogoutTestClient::class]]);
        $http = new class extends Http {
            public array $calls = [];

            public function request(string $url, ?array $form = null, ?array $basicAuth = null, ?string $bearer = null): array
            {
                $this->calls[] = [$url, $form, $basicAuth];
                return [201, '{"assigned":true}'];
            }
        };
        Injector::inst()->registerService($http, Http::class);

        $member = $this->member();
        $member->setField('FriendlyHubSubject', 'sub-new');
        $member->write();
        $controller = new Controller();
        $request = new HTTPRequest('POST', 'mandanten/EditForm');
        $request->setSession(new Session([]));
        $request->getSession()->set(FriendlyHubController::SESSION_SIGNED_IN_KEY, ['at' => time(), 'remember' => false, 'tenant_id' => 7]);
        $controller->setRequest($request);
        $controller->pushCurrent();
        try {
            $this->logInAs($member);
            $tenant = $this->tenant('neu');
            $this->assertCount(1, $http->calls);
            [$url, $form, $auth] = $http->calls[0];
            $this->assertSame('https://hub.example.org/oidc/friendlyhub_app_tenant_endpoint', $url);
            $this->assertSame(['key' => 'neu', 'title' => 'NEU', 'tenant_id' => '7', 'sub' => 'sub-new'], $form);
            $this->assertSame(['friendlyplay', 'secret'], $auth);

            $tenant->Title = 'Umbenannt';
            $tenant->write();
            $this->assertCount(1, $http->calls, 'only new tenants');
        } finally {
            $controller->popCurrent();
        }
    }
}
