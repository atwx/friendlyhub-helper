<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tests;

use Atwx\FriendlyHub\Tenancy\TenantChooser;
use PHPUnit\Framework\TestCase;

class TenantChooserTest extends TestCase
{
    private const KNOWN = [
        ['key' => 'zeta', 'title' => 'Zeta'],
        ['key' => 'atw', 'title' => 'ATW'],
        ['key' => 'nexum', 'title' => 'NEXUM'],
    ];

    public function testTheNamedTenantIsTheOnlyCandidate(): void
    {
        $claims = ['app_tenant' => 'nexum', 'app_tenants' => ['atw']];
        $this->assertSame(['nexum'], (new TenantChooser())->candidates($claims, 'atw', self::KNOWN));
    }

    public function testOfSeveralTheLastUsedFirstThenByName(): void
    {
        $chooser = new TenantChooser();
        $claims = ['app_tenants' => ['zeta', 'nexum', 'atw', '', 5]];
        $this->assertSame(['atw', 'nexum', 'zeta'], $chooser->candidates($claims, null, self::KNOWN));
        $this->assertSame(['zeta', 'atw', 'nexum'], $chooser->candidates($claims, 'zeta', self::KNOWN));
        $this->assertSame(['atw', 'nexum', 'zeta'], $chooser->candidates($claims, 'elsewhere', self::KNOWN), 'last one not among them');
    }

    public function testNothingNamedNothingToOpen(): void
    {
        $this->assertSame([], (new TenantChooser())->candidates([], 'atw', self::KNOWN));
    }
}
