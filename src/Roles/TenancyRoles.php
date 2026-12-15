<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Roles;

use Atwx\FriendlyHub\Tenancy\TenancyAppTenants;
use Atwx\Tenancy\Model\TenantMembership;
use Atwx\Tenancy\TenantScope;
use Psr\Log\LoggerInterface;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Security\Member;

/**
 * AppRoles for sites built on atwx/silverstripe-tenancy: the roles are those of the tenant memberships
 * (TenantMembership.roles), and of several the strongest becomes the person's role in the tenants of the sign-in.
 * Without a role the memberships in those tenants are taken away. friendlyhub has the last word: also the last
 * owner of a tenant is demoted or removed (with a warning in the log).
 *
 *   Atwx\FriendlyHub\Roles\TenancyRoles:
 *     ranking: [owner, editor, viewer]   # strongest first; default: the order of TenantMembership.roles
 *
 * Hooks on the membership for what the site keeps beside the role: `onBeforeFriendlyHubCreate()` before a new
 * membership is written, `onBeforeFriendlyHubRemove()` before one is deleted.
 */
class TenancyRoles implements TenantScopedRoles
{
    use Configurable;
    use Injectable;

    /**
     * @var list<string> role keys, strongest first
     */
    private static array $ranking = [];

    /**
     * Roles that give full administration (e.g. creating tenants): friendlyhub lets only the administration of its
     * tenant give them (reported with admin: true).
     *
     * @var list<string>
     */
    private static array $admin_roles = [];

    public function roles(): array
    {
        $labels = TenantMembership::roleOptions();
        return array_map(
            static fn (string $key): array => [
                'key' => $key,
                'title' => (string) ($labels[$key] ?? $key),
                'admin' => in_array($key, (array) static::config()->get('admin_roles'), true),
            ],
            $this->ranking()
        );
    }

    public function apply(Member $member, array $roles, array $claims): void
    {
        if (!$member->isInDB()) {
            return;
        }
        $role = $this->strongest($roles);
        $this->removeWhatFriendlyHubNoLongerGives($member, $claims);
        // Taking access away also works in tenants that were switched off meanwhile.
        foreach (TenancyAppTenants::fromClaims($claims, $role !== null) as $tenant) {
            TenantScope::withoutScope(function () use ($tenant, $member, $role): void {
                $membership = TenantMembership::get()->filter([
                    'TenantID' => (int) $tenant->ID,
                    'MemberID' => (int) $member->ID,
                ])->first();
                if ($role === null) {
                    if ($membership instanceof TenantMembership) {
                        $this->warnIfLastOwner($membership, null);
                        $membership->extend('onBeforeFriendlyHubRemove');
                        $membership->delete();
                    }
                    return;
                }
                if (!$membership instanceof TenantMembership) {
                    $membership = TenantMembership::create([
                        'TenantID' => (int) $tenant->ID,
                        'MemberID' => (int) $member->ID,
                        'Role' => $role,
                    ]);
                    $membership->extend('onBeforeFriendlyHubCreate');
                    $membership->write();
                    return;
                }
                if ($membership->Role !== $role) {
                    $this->warnIfLastOwner($membership, $role);
                    $membership->Role = $role;
                    $membership->write();
                }
            });
        }
    }

    /**
     * friendlyhub names all of the site's tenants the person may use (`all_app_tenants`); memberships of someone who
     * signs in with friendlyhub in any other tenant are taken away (friendlyhub has the last word on them).
     */
    private function removeWhatFriendlyHubNoLongerGives(Member $member, array $claims): void
    {
        if (is_array($claims['all_app_tenants'] ?? null)) {
            $managed = is_array($claims['managed_app_tenants'] ?? null)
                ? array_values(array_filter($claims['managed_app_tenants'], 'is_string'))
                : null;
            $this->keepOnly($member, array_values(array_filter($claims['all_app_tenants'], 'is_string')), $managed);
        }
    }

    public function keepOnly(Member $member, array $keys, ?array $managed = null): void
    {
        $keep = $keys;
        TenantScope::withoutScope(function () use ($member, $keep, $managed): void {
            foreach (TenantMembership::get()->filter('MemberID', (int) $member->ID) as $membership) {
                $slug = (string) $membership->Tenant()->Slug;
                if ($managed !== null && !in_array($slug, $managed, true)) {
                    continue;
                }
                if (!in_array($slug, $keep, true)) {
                    $this->warnIfLastOwner($membership, null);
                    $membership->extend('onBeforeFriendlyHubRemove');
                    $membership->delete();
                }
            }
        });
    }

    /**
     * The strongest of the roles, or null.
     */
    public function strongest(array $roles): ?string
    {
        foreach ($this->ranking() as $role) {
            if (in_array($role, $roles, true)) {
                return $role;
            }
        }
        return null;
    }

    /**
     * @return list<string>
     */
    private function ranking(): array
    {
        $known = array_keys(TenantMembership::roleOptions());
        $ranking = array_values(array_filter(
            (array) static::config()->get('ranking'),
            static fn ($key): bool => is_string($key) && in_array($key, $known, true)
        ));
        return $ranking ?: array_map('strval', $known);
    }

    private function warnIfLastOwner(TenantMembership $membership, ?string $newRole): void
    {
        if ($membership->Role !== 'owner' || $newRole === 'owner') {
            return;
        }
        $others = TenantMembership::get()
            ->filter(['TenantID' => (int) $membership->TenantID, 'Role' => 'owner'])
            ->exclude('ID', (int) $membership->ID);
        if (!$others->exists()) {
            Injector::inst()->get(LoggerInterface::class)->warning(sprintf(
                'friendlyhub took the owner role from member #%d; tenant #%d has no owner left.',
                (int) $membership->MemberID,
                (int) $membership->TenantID
            ));
        }
    }
}
