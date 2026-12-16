<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Roles;

use SilverStripe\Security\Member;

/**
 * Roles that live in the site's own tenants (e.g. TenancyRoles): what friendlyhub gives can be taken away per
 * tenant, also outside a sign-in (back-channel logout after access was taken away).
 */
interface TenantScopedRoles extends AppRoles
{
    /**
     * Takes away the member's memberships in all tenants but these (keys); none left with an empty list. With
     * $managed only memberships in those tenants (the ones friendlyhub knows) are taken away: a tenant someone
     * created on the site and friendlyhub has not assigned yet stays.
     *
     * @param list<string> $keys
     * @param list<string>|null $managed
     */
    public function keepOnly(Member $member, array $keys, ?array $managed = null): void;
}
