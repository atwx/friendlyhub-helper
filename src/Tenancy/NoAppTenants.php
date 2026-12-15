<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tenancy;

use SilverStripe\Security\Member;

/**
 * Default: the site has no tenants of its own.
 */
class NoAppTenants implements AppTenants
{
    public function currentKey(): ?string
    {
        return null;
    }

    public function tenants(): array
    {
        return [];
    }

    public function lastKey(Member $member): ?string
    {
        return null;
    }

    public function open(string $key, Member $member): bool
    {
        return false;
    }
}
