<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Roles;

use SilverStripe\Security\Member;

/**
 * Default: the site offers no roles; friendlyhub only says who someone is.
 */
class NoAppRoles implements AppRoles
{
    public function roles(): array
    {
        return [];
    }

    public function apply(Member $member, array $roles, array $claims): void
    {
    }
}
