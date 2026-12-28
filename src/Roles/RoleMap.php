<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Roles;

use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Security\Group;
use SilverStripe\Security\Member;

/**
 * Roles of a website, each pointing to a Silverstripe group (by its code). What the group may do is set up
 * once on the site. On every sign-in the member is put exactly into the groups of their roles and taken out
 * of the other groups of this map; groups outside the map are never touched.
 *
 *   Atwx\FriendlyHub\Roles\RoleMap:
 *     roles:
 *       administration: { title: 'Administration', group: 'administrators', admin: true }
 *       redaktion: { title: 'Redaktion', group: 'content-authors' }
 *
 *   SilverStripe\Core\Injector\Injector:
 *     Atwx\FriendlyHub\Roles\AppRoles:
 *       class: Atwx\FriendlyHub\Roles\RoleMap
 *
 * A group with ADMIN rights is only given for a role marked `admin: true`, so that a harmlessly named role
 * does not turn into an administrator by accident.
 */
class RoleMap implements AppRoles
{
    use Configurable;
    use Injectable;

    /**
     * @var array<string,array{title?:string,group?:string,admin?:bool}>
     */
    private static array $roles = [];

    public function roles(): array
    {
        $roles = [];
        foreach ($this->map() as $key => $role) {
            $roles[] = ['key' => $key, 'title' => $role['title'], 'admin' => $role['admin']];
        }
        return $roles;
    }

    public function apply(Member $member, array $roles, array $claims): void
    {
        $wanted = [];
        $managed = [];
        foreach ($this->map() as $key => $role) {
            $group = Group::get()->filter('Code', $role['group'])->first();
            if (!$group instanceof Group) {
                error_log(sprintf('friendlyhub role "%s": group "%s" does not exist.', $key, $role['group']));
                continue;
            }
            $managed[$group->ID] = $group;
            if (!in_array($key, $roles, true)) {
                continue;
            }
            if (!$role['admin'] && $this->hasAdminRights($group)) {
                error_log(sprintf(
                    'friendlyhub role "%s": group "%s" has ADMIN rights, but the role is not marked admin: true.',
                    $key,
                    $role['group']
                ));
                continue;
            }
            $wanted[$group->ID] = true;
        }
        foreach ($managed as $id => $group) {
            $isIn = $member->Groups()->filter('ID', $id)->exists();
            if (isset($wanted[$id]) && !$isIn) {
                // Added from the group's side: $member->Groups()->add() silently refuses groups with ADMIN rights
                // unless an administrator is signed in, and during a sign-in nobody is. Whether the role may give
                // ADMIN rights has been checked above.
                $group->DirectMembers()->add($member);
            } elseif (!isset($wanted[$id]) && $isIn) {
                $member->Groups()->remove($group);
            }
        }
    }

    /**
     * @return array<string,array{title:string,group:string,admin:bool}>
     */
    private function map(): array
    {
        $map = [];
        foreach ((array) static::config()->get('roles') as $key => $role) {
            $key = trim((string) $key);
            $group = is_array($role) ? trim((string) ($role['group'] ?? '')) : '';
            if ($key === '' || $group === '') {
                continue;
            }
            $map[$key] = [
                'title' => trim((string) ($role['title'] ?? '')) ?: $key,
                'group' => $group,
                'admin' => (bool) ($role['admin'] ?? false),
            ];
        }
        return $map;
    }

    /**
     * ADMIN on the group itself, on a parent group (permissions are inherited) or through a permission role.
     */
    private function hasAdminRights(Group $group): bool
    {
        $groups = array_merge([$group], $group->getAncestors()->toArray());
        foreach ($groups as $candidate) {
            if ($candidate->Permissions()->filter('Code', 'ADMIN')->exists()) {
                return true;
            }
            foreach ($candidate->Roles() as $permissionRole) {
                if ($permissionRole->Codes()->filter('Code', 'ADMIN')->exists()) {
                    return true;
                }
            }
        }
        return false;
    }
}
