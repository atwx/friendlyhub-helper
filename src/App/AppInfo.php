<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\App;

use Atwx\FriendlyHub\Security\NetworkLogoutExtension;
use SilverStripe\Control\Director;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Injector\Injectable;

/**
 * How the site presents itself in friendlyhub's list of apps: an icon and a short description. friendlyhub
 * fetches them from /friendlyhub/app.
 *
 *   Atwx\FriendlyHub\App\AppInfo:
 *     icon: '/icons/icon.svg'          # path on the site or absolute https URL; square, SVG or PNG
 *     description: 'Bestenlisten, Signale und Achievements für Spiele'
 *     title: 'friendlyplay'            # optional, friendlyhub's own name for the app wins
 */
class AppInfo
{
    use Configurable;
    use Injectable;

    private static string $title = '';

    private static string $description = '';

    private static string $icon = '';

    /**
     * `login` starts the sign-in with friendlyhub; friendlyhub links its list of apps there, so that people who
     * are signed in to friendlyhub arrive signed in.
     *
     * `backchannel_logout` and `post_logout` let friendlyhub fill in the addresses for signing out; `cancel` is
     * where its login page links back to ("back to the site") without a loop to friendlyhub.
     *
     * @return array{title:string,description:string,icon:string,url:string,login:string,cancel:string,backchannel_logout:string,post_logout:string}
     */
    public function info(): array
    {
        $config = static::config();
        return [
            'title' => mb_substr(trim((string) $config->get('title')), 0, 255),
            'description' => mb_substr(trim((string) $config->get('description')), 0, 255),
            'icon' => $this->iconURL(trim((string) $config->get('icon'))),
            'url' => Director::absoluteBaseURL(),
            'login' => Director::absoluteURL('friendlyhub/login'),
            'backchannel_logout' => Director::absoluteURL('friendlyhub/backchannel'),
            'cancel' => Director::absoluteURL('friendlyhub/cancel'),
            'post_logout' => NetworkLogoutExtension::postLogoutRedirectURI(),
        ];
    }

    private function iconURL(string $icon): string
    {
        if ($icon === '') {
            return '';
        }
        if (preg_match('#^https?://#i', $icon)) {
            return $icon;
        }
        return Director::absoluteURL('/' . ltrim($icon, '/'));
    }
}
