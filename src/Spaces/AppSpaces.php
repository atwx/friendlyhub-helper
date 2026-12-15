<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Spaces;

use SilverStripe\Security\Member;

/**
 * Spaces are what a site switches between one level below its tenants (in friendlyplay the games).
 * friendlyhub shows them per tenant and lets the tenant's administrators give people either all spaces of
 * the tenant or single ones. Without spaces given, people see none. A site with spaces implements this and
 * registers it:
 *
 *   SilverStripe\Core\Injector\Injector:
 *     Atwx\FriendlyHub\Spaces\AppSpaces:
 *       class: App\Security\MySpaces
 */
interface AppSpaces
{
    /**
     * All spaces of the site, fetched live by friendlyhub's administration. `tenant` is the key of the site's
     * tenant the space belongs to (as in AppTenants::tenants()), empty for a site without tenants.
     *
     * @return list<array{key:string,title:string,tenant?:string}>
     */
    public function spaces(): array;

    /**
     * Brings the member in line with the spaces friendlyhub gave for this sign-in. Called on every sign-in.
     *
     * @param bool $all all spaces of the tenant(s) of this sign-in, now and later
     * @param list<string> $spaces single spaces (keys from spaces()), when not all
     * @param array<string,mixed> $claims the verified ID token
     */
    public function apply(Member $member, bool $all, array $spaces, array $claims): void;
}
