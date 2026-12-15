<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tests;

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
use SilverStripe\Security\Member;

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
}
