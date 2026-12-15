<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tenancy;

use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Security\Member;

/**
 * Opens the site's tenant of a sign-in. friendlyhub already chose its own tenant (the one the person chose last
 * there); the sign-in names the site's tenant (`app_tenant`) or those assigned to the friendlyhub tenant
 * (`app_tenants`). Of several, the one the person used last here wins, else the first by name.
 */
class TenantChooser
{
    use Injectable;

    /**
     * @return string|null the key of the tenant opened
     */
    public function open(Member $member, array $claims): ?string
    {
        $tenants = Injector::inst()->get(AppTenants::class);
        foreach ($this->candidates($claims, $tenants->lastKey($member), $tenants->tenants()) as $key) {
            if ($tenants->open($key, $member)) {
                return $key;
            }
        }
        return null;
    }

    /**
     * The keys of the sign-in in the order they are tried.
     *
     * @param list<array{key:string,title:string}> $known
     * @return list<string>
     */
    public function candidates(array $claims, ?string $last, array $known): array
    {
        $keys = self::keysOf($claims);
        if (count($keys) < 2) {
            return $keys;
        }
        $titles = array_column($known, 'title', 'key');
        usort($keys, static fn (string $a, string $b): int => strcasecmp($titles[$a] ?? $a, $titles[$b] ?? $b));
        if ($last !== null && in_array($last, $keys, true)) {
            $keys = array_values(array_unique(array_merge([$last], $keys)));
        }
        return $keys;
    }

    /**
     * The site's tenant keys a sign-in names: `app_tenant`, else `app_tenants`.
     *
     * @return list<string>
     */
    public static function keysOf(array $claims): array
    {
        if (is_string($claims['app_tenant'] ?? null) && $claims['app_tenant'] !== '') {
            return [$claims['app_tenant']];
        }
        $keys = is_array($claims['app_tenants'] ?? null) ? $claims['app_tenants'] : [];
        $keys = array_filter($keys, static fn ($key): bool => is_string($key) && $key !== '');
        return array_values(array_unique($keys));
    }
}
