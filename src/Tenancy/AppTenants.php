<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tenancy;

use SilverStripe\Security\Member;

/**
 * What the host site tells friendlyhub about its own tenants, and how it opens one after a sign-in. A site with
 * several tenants (e.g. one organisation per subdomain) implements this and registers it; sites built on
 * atwx/silverstripe-tenancy use TenancyAppTenants:
 *
 *   SilverStripe\Core\Injector\Injector:
 *     Atwx\FriendlyHub\Tenancy\AppTenants:
 *       class: Atwx\FriendlyHub\Tenancy\TenancyAppTenants
 *
 * Which tenant opens after a sign-in is decided by the helper (TenantChooser): the one the sign-in names, else of
 * those assigned to the friendlyhub tenant the one the person used last here, else the first by name.
 */
interface AppTenants
{
    /**
     * Key of the site's tenant this sign-in is for (e.g. its slug), or null for a
     * site without tenants of its own (then FRIENDLYHUB_TENANT_ID is used).
     */
    public function currentKey(): ?string;

    /**
     * All tenants of the site, for friendlyhub's administration to assign them to its tenants.
     *
     * @return list<array{key:string,title:string}>
     */
    public function tenants(): array;

    /**
     * Key of the tenant the person used last on the site, or null.
     */
    public function lastKey(Member $member): ?string;

    /**
     * Opens the tenant for the person (e.g. remembers it in the session). False when the person may not use it,
     * then the next candidate is tried.
     */
    public function open(string $key, Member $member): bool;
}
