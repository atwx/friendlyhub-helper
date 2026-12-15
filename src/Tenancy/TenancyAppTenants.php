<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tenancy;

use Atwx\Tenancy\Model\Tenant;
use Atwx\Tenancy\Model\TenantMembership;
use Atwx\Tenancy\Resolver\SessionStrategy;
use Atwx\Tenancy\TenantResolver;
use Atwx\Tenancy\TenantScope;
use SilverStripe\Control\Controller;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\ORM\DB;
use SilverStripe\Security\Member;

/**
 * AppTenants for sites built on atwx/silverstripe-tenancy: the tenants are the active ones with a slug (the key).
 * The last used tenant is `Member.LastTenantID` where the site keeps one, else the tenant in the session; opening
 * a tenant needs a membership and remembers it in the session (and in LastTenantID, where there is one).
 */
class TenancyAppTenants implements AppTenants
{
    public function currentKey(): ?string
    {
        $tenant = Injector::inst()->get(TenantResolver::class)->current();
        // The fallback tenant (CLI, unknown hosts) is no tenant anyone started from.
        if (!$tenant || $tenant->IsDefault) {
            return null;
        }
        $slug = trim((string) $tenant->Slug);
        return $slug !== '' ? $slug : null;
    }

    public function tenants(): array
    {
        return TenantScope::withoutScope(function (): array {
            $tenants = [];
            foreach (Tenant::get()->filter('Active', true)->sort('Title') as $tenant) {
                if (trim((string) $tenant->Slug) !== '') {
                    $tenants[] = ['key' => (string) $tenant->Slug, 'title' => (string) $tenant->Title];
                }
            }
            return $tenants;
        });
    }

    public function lastKey(Member $member): ?string
    {
        $id = $member->hasField('LastTenantID') ? (int) $member->getField('LastTenantID') : 0;
        if (!$id) {
            $request = Controller::curr()?->getRequest();
            $id = $request && $request->hasSession()
                ? (int) $request->getSession()->get(SessionStrategy::SESSION_KEY)
                : 0;
        }
        $tenant = $id ? TenantScope::withoutScope(fn () => Tenant::get()->byID($id)) : null;
        return $tenant instanceof Tenant && trim((string) $tenant->Slug) !== '' ? (string) $tenant->Slug : null;
    }

    public function open(string $key, Member $member): bool
    {
        $tenant = TenantScope::withoutScope(function () use ($key, $member): ?Tenant {
            $tenant = Tenant::get()->filter(['Slug' => $key, 'Active' => true])->first();
            return $tenant instanceof Tenant && TenantMembership::get()->filter([
                'TenantID' => (int) $tenant->ID,
                'MemberID' => (int) $member->ID,
            ])->exists() ? $tenant : null;
        });
        if (!$tenant) {
            return false;
        }
        if ($member->hasField('LastTenantID')) {
            // A bookkeeping value: no write(), which would run the member's validation and hooks.
            DB::prepared_query(
                'UPDATE "Member" SET "LastTenantID" = ? WHERE "ID" = ?',
                [(int) $tenant->ID, (int) $member->ID]
            );
            $member->setField('LastTenantID', (int) $tenant->ID);
        }
        $request = Controller::curr()?->getRequest();
        if ($request && $request->hasSession()) {
            SessionStrategy::remember($request, $tenant);
        }
        return true;
    }

    /**
     * The tenants a sign-in names (all of them, or only the active ones).
     *
     * @return list<Tenant>
     */
    public static function fromClaims(array $claims, bool $activeOnly = true): array
    {
        $keys = TenantChooser::keysOf($claims);
        if (!$keys) {
            return [];
        }
        return TenantScope::withoutScope(function () use ($keys, $activeOnly): array {
            $tenants = Tenant::get()->filter('Slug', $keys);
            if ($activeOnly) {
                $tenants = $tenants->filter('Active', true);
            }
            return $tenants->toArray();
        });
    }
}
