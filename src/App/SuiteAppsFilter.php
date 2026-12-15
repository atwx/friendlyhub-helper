<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\App;

use Atwx\SilverstripeFrontdeskKit\View\AppSwitcherFilter;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;

/**
 * For sites with the app switcher of atwx/silverstripe-frontdesk-kit: someone who signed in with friendlyhub sees
 * only the apps friendlyhub gave them (and this one), each linked to its sign-in with friendlyhub, with the icon
 * and description the app reports. Others see the suite's list as configured.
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
            if ($key === $current) {
                continue;
            }
            $entry = $apps[$key] ?? ['title' => '', 'description' => '', 'logo' => ''];
            $entry['title'] = (string) ($entry['title'] ?? '') ?: (string) $app['title'];
            $entry['url'] = (string) $app['url'];
            if ((string) $app['icon'] !== '') {
                $entry['logo'] = (string) $app['icon'];
            }
            if ((string) $app['description'] !== '') {
                $entry['description'] = (string) $app['description'];
            }
            $result[$key] = $entry;
        }
        return $result;
    }
}
