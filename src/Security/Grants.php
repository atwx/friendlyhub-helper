<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Security;

use Atwx\FriendlyHub\Roles\AppRoles;
use Atwx\FriendlyHub\Roles\TenantScopedRoles;
use Atwx\FriendlyHub\Spaces\AppSpaces;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Security\Member;

/**
 * Applies what friendlyhub gives (roles and spaces) and takes it away again, on a sign-in and on a back-channel
 * logout that says the access changed.
 */
class Grants
{
    use Injectable;

    public function apply(Member $member, array $roles, array $claims): void
    {
        Injector::inst()->get(AppRoles::class)->apply($member, $roles, $claims);
        $spaces = is_array($claims['spaces'] ?? null) ? array_values(array_filter($claims['spaces'], 'is_string')) : [];
        $all = ($claims['all_spaces'] ?? false) === true;
        Injector::inst()->get(AppSpaces::class)->apply($member, $all, $spaces, $claims);
    }

    /**
     * Everything the roles and spaces gave, in the tenants the claims name (all of them without tenants).
     */
    public function takeAway(Member $member, array $claims): void
    {
        $this->apply($member, [], array_merge($claims, ['roles' => [], 'all_spaces' => false, 'spaces' => []]));
    }

    /**
     * After friendlyhub took access away: with no access left to the site at all everything goes; otherwise only
     * the memberships in the site's tenants that are no longer among `all_app_tenants` (sites with tenants).
     */
    public function afterRevocation(Member $member, array $claims): void
    {
        $keep = is_array($claims['all_app_tenants'] ?? null)
            ? array_values(array_filter($claims['all_app_tenants'], 'is_string'))
            : null;
        $managed = is_array($claims['managed_app_tenants'] ?? null)
            ? array_values(array_filter($claims['managed_app_tenants'], 'is_string'))
            : null;
        if (($claims['has_access'] ?? true) === false) {
            $roles = Injector::inst()->get(AppRoles::class);
            if ($roles instanceof TenantScopedRoles) {
                $roles->keepOnly($member, [], $managed);
            } else {
                $this->takeAway($member, $claims);
            }
            return;
        }
        $roles = Injector::inst()->get(AppRoles::class);
        if ($keep !== null && $roles instanceof TenantScopedRoles) {
            $roles->keepOnly($member, $keep, $managed);
        }
    }
}
