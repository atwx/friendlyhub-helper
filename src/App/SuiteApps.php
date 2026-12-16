<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\App;

use SilverStripe\Core\Injector\Injectable;
use SilverStripe\ORM\DB;
use SilverStripe\Security\Member;

/**
 * The apps a person may use, as friendlyhub sends them with every sign-in (`suite_apps`: friendlyhub itself and
 * the apps they have access to). Kept on the member (`FriendlyHubApps`) for the app switcher (SuiteAppsFilter).
 */
class SuiteApps
{
    use Injectable;

    public function remember(Member $member, array $claims): void
    {
        if (!is_array($claims['suite_apps'] ?? null) || !$member->isInDB()) {
            return;
        }
        $apps = [];
        foreach (array_slice($claims['suite_apps'], 0, 50) as $entry) {
            $key = is_array($entry) && is_string($entry['key'] ?? null) ? strtolower(trim($entry['key'])) : '';
            $url = is_array($entry) ? $this->url($entry['url'] ?? null) : '';
            if (!preg_match('/^[a-z0-9._-]{1,128}$/', $key) || $url === '') {
                continue;
            }
            $apps[$key] = [
                'key' => $key,
                'title' => $this->text($entry['title'] ?? null) ?: $key,
                'url' => $url,
                'icon' => $this->url($entry['icon'] ?? null),
                'description' => $this->text($entry['description'] ?? null),
            ];
        }
        $json = json_encode(array_values($apps), JSON_THROW_ON_ERROR);
        // A bookkeeping value: no write(), which would run the member's validation and hooks.
        DB::prepared_query('UPDATE "Member" SET "FriendlyHubApps" = ? WHERE "ID" = ?', [$json, (int) $member->ID]);
        $member->setField('FriendlyHubApps', $json);
    }

    /**
     * The apps friendlyhub named at the person's last sign-in, or null when it never did (e.g. someone who signs
     * in locally).
     *
     * @return list<array{key:string,title:string,url:string,icon:string,description:string}>|null
     */
    public function of(Member $member): ?array
    {
        $json = (string) $member->getField('FriendlyHubApps');
        $apps = $json !== '' ? json_decode($json, true) : null;
        return is_array($apps) ? $apps : null;
    }

    private function url(mixed $url): string
    {
        $url = is_string($url) ? trim($url) : '';
        return strlen($url) <= 2048 && preg_match('#^https?://[^\s/@]+(/\S*)?$#i', $url) ? $url : '';
    }

    private function text(mixed $text): string
    {
        return is_string($text) ? mb_substr(trim($text), 0, 255) : '';
    }
}
