<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Spaces;

use SilverStripe\Security\Member;

/**
 * Default: the site has no spaces.
 */
class NoAppSpaces implements AppSpaces
{
    public function spaces(): array
    {
        return [];
    }

    public function apply(Member $member, bool $all, array $spaces, array $claims): void
    {
    }
}
