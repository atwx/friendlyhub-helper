<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tests;

use Atwx\FriendlyHub\App\SuiteApps;
use Atwx\FriendlyHub\App\SuiteAppsFilter;
use Atwx\SilverstripeFrontdeskKit\View\AppSwitcherFilter;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\Security\Member;

class SuiteAppsTest extends SapphireTest
{
    protected $usesDatabase = true;

    private const CLAIMS = ['suite_apps' => [
        ['key' => 'friendlyhub', 'title' => 'friendlyhub', 'url' => 'https://hub.example.org/'],
        ['key' => 'friendlyplay', 'title' => 'friendlyplay', 'url' => 'https://play.example.org/friendlyhub/login',
            'icon' => 'https://play.example.org/icons/icon.svg', 'description' => 'Spiele'],
        ['key' => 'friendlychat', 'title' => 'friendlychat', 'url' => 'https://chat.example.org/friendlyhub/login'],
        ['key' => 'evil', 'title' => 'Evil', 'url' => 'javascript:alert(1)'],
    ]];

    private function member(): Member
    {
        $member = Member::create(['Email' => 'apps-' . uniqid() . '@example.org']);
        $member->write();
        return $member;
    }

    public function testTheAppsOfTheSignInAreKeptWithSafeAddressesOnly(): void
    {
        $member = $this->member();
        $this->assertNull(SuiteApps::singleton()->of($member), 'never signed in with friendlyhub');
        SuiteApps::singleton()->remember($member, self::CLAIMS);
        $apps = SuiteApps::singleton()->of(Member::get()->byID($member->ID));
        $this->assertSame(['friendlyhub', 'friendlyplay', 'friendlychat'], array_column($apps, 'key'));
        $this->assertSame('https://play.example.org/icons/icon.svg', $apps[1]['icon']);
    }

    public function testTheSwitcherShowsOnlyTheGivenAppsToPeopleFromFriendlyHub(): void
    {
        if (!interface_exists(AppSwitcherFilter::class)) {
            $this->markTestSkipped('atwx/silverstripe-frontdesk-kit is not installed.');
        }
        $suite = [
            'friendlyplay' => ['title' => 'friendlyplay', 'description' => 'Bestenlisten', 'logo' => 'play.svg'],
            'friendlyboard' => ['title' => 'friendlyboard', 'description' => 'Projekte', 'logo' => 'board.svg', 'url' => 'https://board.example.org'],
            'friendlyhub' => ['title' => 'friendlyhub', 'description' => 'Anmeldung', 'logo' => 'hub.svg'],
        ];
        $member = $this->member();
        $this->logInAs($member);
        $this->assertSame($suite, (new SuiteAppsFilter())->filter($suite, 'friendlyplay'), 'nothing from friendlyhub yet');

        SuiteApps::singleton()->remember($member, self::CLAIMS);
        $this->logInAs(Member::get()->byID($member->ID));
        $apps = (new SuiteAppsFilter())->filter($suite, 'friendlyplay');
        $this->assertSame(['friendlyhub', 'friendlychat', 'friendlyplay'], array_keys($apps), 'not friendlyboard; friendlyhub first, then by name');
        $this->assertSame(
            array_keys($apps),
            array_keys((new SuiteAppsFilter())->filter($suite, 'friendlychat')),
            'the same order in every app'
        );
        $this->assertArrayNotHasKey('url', $apps['friendlyplay'], 'the current app links nowhere');
        $this->assertSame('hub.svg', $apps['friendlyhub']['logo'], 'the suite logo without a reported icon');
        $this->assertSame('https://chat.example.org/friendlyhub/login', $apps['friendlychat']['url']);
    }
}
