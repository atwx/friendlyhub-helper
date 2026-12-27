<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\App;

use Atwx\SilverstripeFrontdeskKit\View\AppSwitcherFilter;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;

// Silverstripe loads every class of a module when it builds its config; without the (optional) frontdesk kit
// the missing interface would be a fatal error there.
if (!interface_exists(AppSwitcherFilter::class)) {
    return;
}

/**
 * For sites with the app switcher of atwx/silverstripe-frontdesk-kit: someone who signed in with friendlyhub sees
 * only the apps friendlyhub gave them (and this one), each linked to its sign-in with friendlyhub, with the icon
 * and description the app reports. Others see the suite's list as configured. The order is the same in every app:
 * friendlyhub first, then the others by name (the current app at its place, not first).
 *
 *   Atwx\SilverstripeFrontdeskKit\View\FrontdeskAppSwitcher:
 *     filter: Atwx\FriendlyHub\App\SuiteAppsFilter
 */
class SuiteAppsFilter implements AppSwitcherFilter
{
    public function filter(array $apps, string $current): array
    {
        $member = Security::getCurrentUser();
        $given = $member instanceof Member ? SuiteApps::singleton()->of($member) : null;
        if ($given === null) {
            return $apps;
        }
        $result = [];
        if (isset($apps[$current])) {
            $result[$current] = $apps[$current];
        }
        foreach ($given as $app) {
            $key = (string) $app['key'];
            // The current app keeps the suite's entry (it links nowhere); missing there, it is built like the others.
            if ($key === $current && isset($result[$current])) {
                continue;
            }
            $entry = $apps[$key] ?? ['title' => '', 'description' => '', 'logo' => ''];
            $entry['title'] = (string) ($entry['title'] ?? '') ?: (string) $app['title'];
            if ($key !== $current) {
                $entry['url'] = (string) $app['url'];
            }
            if ((string) $app['icon'] !== '') {
                $entry['logo'] = (string) $app['icon'];
            }
            if ((string) $app['description'] !== '') {
                $entry['description'] = (string) $app['description'];
            }
            $result[$key] = $entry;
        }
        uksort($result, static function (string $a, string $b) use ($result): int {
            if ($a === 'friendlyhub' || $b === 'friendlyhub') {
                return $a === 'friendlyhub' ? ($b === 'friendlyhub' ? 0 : -1) : 1;
            }
            return strcasecmp((string) ($result[$a]['title'] ?? $a), (string) ($result[$b]['title'] ?? $b));
        });
        return $result;
    }
}
