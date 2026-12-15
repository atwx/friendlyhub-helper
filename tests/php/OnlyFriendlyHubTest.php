<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tests;

use Atwx\FriendlyHub\Control\FriendlyHubController;
use Atwx\FriendlyHub\Security\FriendlyHubAuthenticator;
use Atwx\FriendlyHub\Security\OnlyFriendlyHubExtension;
use SilverStripe\Core\Environment;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\Security\MemberAuthenticator\MemberAuthenticator;
use SilverStripe\Security\Security;

class OnlyFriendlyHubTest extends FunctionalTest
{
    protected $usesDatabase = true;

    protected function setUp(): void
    {
        parent::setUp();
        Environment::setEnv('FRIENDLYHUB_ISSUER', 'https://hub.example.org');
        Environment::setEnv('FRIENDLYHUB_CLIENT_ID', 'friendlyplay');
        Environment::setEnv('FRIENDLYHUB_CLIENT_SECRET', 'secret');
        Injector::inst()->load([Security::class => ['properties' => ['Authenticators' => [
            'default' => '%$' . MemberAuthenticator::class,
            'friendlyhub' => '%$' . FriendlyHubAuthenticator::class,
        ]]]]);
        $this->autoFollowRedirection = false;
        // Sites with a Page class but without the CMS: the login page without a page around it.
        if (!class_exists('SilverStripe\\CMS\\Controllers\\ModelAsController')) {
            Security::config()->set('page_class', null);
        }
    }

    public function testOffTheLoginPageStaysAsItIs(): void
    {
        FriendlyHubController::config()->set('only_friendlyhub', false);
        $response = $this->get('Security/login');
        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString('MemberLoginForm', $response->getBody());
    }

    public function testOnTheLoginPageSendsPeopleToFriendlyHub(): void
    {
        FriendlyHubController::config()->set('only_friendlyhub', true);
        $response = $this->get('Security/login?BackURL=' . rawurlencode('/spiele'));
        $this->assertSame(302, $response->getStatusCode());
        $this->assertStringEndsWith('friendlyhub/login?BackURL=%2Fspiele', (string) $response->getHeader('Location'));
    }

    public function testEmergencyAccessShowsTheFullLoginPage(): void
    {
        FriendlyHubController::config()->set('only_friendlyhub', true);
        $response = $this->get('Security/login?local=1');
        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString('MemberLoginForm', $response->getBody());
    }

    public function testBackFromFriendlyHubShowsOnlyItsButtonOnceWithoutALoop(): void
    {
        FriendlyHubController::config()->set('only_friendlyhub', true);
        $response = $this->get('friendlyhub/cancel?BackURL=' . rawurlencode('/spiele'));
        $this->assertStringEndsWith('/spiele', (string) $response->getHeader('Location'));
        $this->assertTrue((bool) $this->session()->get(OnlyFriendlyHubExtension::CANCELLED_KEY));

        $page = $this->get('Security/login?BackURL=' . rawurlencode('/spiele'));
        $this->assertSame(200, $page->getStatusCode());
        $this->assertStringContainsString('FriendlyHubLoginForm', $page->getBody());
        $this->assertStringNotContainsString('MemberLoginForm', $page->getBody(), 'the normal login stays hidden');

        $this->assertSame(302, $this->get('Security/login')->getStatusCode(), 'next time: friendlyhub again');
    }

    public function testCancelOnlyGoesBackToLocalPages(): void
    {
        $response = $this->get('friendlyhub/cancel?BackURL=' . rawurlencode('https://evil.example/'));
        $this->assertStringNotContainsString('evil.example', (string) $response->getHeader('Location'));
    }
}
