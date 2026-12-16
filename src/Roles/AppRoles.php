<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Roles;

use SilverStripe\Security\Member;

/**
 * The roles a site offers in friendlyhub, and what a role means on the site. friendlyhub only hands out
 * roles; the site decides what a role may do. Websites use RoleMap (roles mapped to groups), products
 * implement this themselves and register it:
 *
 *   SilverStripe\Core\Injector\Injector:
 *     Atwx\FriendlyHub\Roles\AppRoles:
 *       class: App\Security\MyAppRoles
 *
 * As soon as a site offers roles, a sign-in needs at least one of them.
 */
interface AppRoles
{
    /**
     * All roles of the site, fetched live by friendlyhub's administration. `admin` marks a role that gives
     * full administration rights; friendlyhub lets only the tenant's administrators hand it out.
     *
     * @return list<array{key:string,title:string,admin?:bool}>
     */
    public function roles(): array;

    /**
     * Brings the member in line with the roles friendlyhub gave for this sign-in (only keys from roles(),
     * possibly none: then everything the roles gave is taken away). Called on every sign-in.
     *
     * @param list<string> $roles
     * @param array<string,mixed> $claims the verified ID token
     */
    public function apply(Member $member, array $roles, array $claims): void;
}
