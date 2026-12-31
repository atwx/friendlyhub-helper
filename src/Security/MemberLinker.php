<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Security;

use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Security\Member;
use SilverStripe\Security\Permission;

/**
 * One-off for a site that had members before it got the sign-in with friendlyhub: links them to their friendlyhub
 * identities by a list "email;sub" exported there. This is the only place where an email address decides, and only
 * for a list somebody checked first (LinkMembersTask); the sign-in itself never matches by email.
 */
class MemberLinker
{
    use Injectable;

    public const LINK = 'link';

    public const LINKED = 'linked';

    public const CONFLICT = 'conflict';

    public const UNKNOWN = 'unknown';

    public const INVALID = 'invalid';

    /**
     * What linking would do, without changing anything.
     *
     * @return list<array{status: string, email: string, sub: string, member: ?Member, admin: bool, note: string}>
     */
    public function plan(string $list): array
    {
        $rows = [];
        $emails = [];
        $subs = [];
        foreach (preg_split('/\R/', $list) ?: [] as $line) {
            $line = trim($line);
            // Without "@" and ";": what sake prints around the list.
            if ($line === '' || str_starts_with($line, '#') || strpbrk($line, '@;') === false) {
                continue;
            }
            $parts = array_map('trim', explode(';', $line));
            $email = strtolower($parts[0]);
            $sub = $parts[1] ?? '';
            $emails[$email] = ($emails[$email] ?? 0) + 1;
            $subs[$sub] = ($subs[$sub] ?? 0) + 1;
            $rows[] = ['email' => $email, 'sub' => $sub, 'valid' => count($parts) === 2
                && filter_var($email, FILTER_VALIDATE_EMAIL) !== false
                && preg_match('/^[A-Za-z0-9._~-]{16,128}$/', $sub) === 1];
        }
        return array_map(function (array $row) use ($emails, $subs): array {
            [$status, $member, $note] = match (true) {
                !$row['valid'] => [self::INVALID, null, 'not "email;sub"'],
                $emails[$row['email']] > 1 || $subs[$row['sub']] > 1 => [self::CONFLICT, null, 'more than once in the list'],
                default => $this->check($row['email'], $row['sub']),
            };
            return [
                'status' => $status,
                'email' => $row['email'],
                'sub' => $row['sub'],
                'member' => $member,
                'admin' => $member !== null && (bool) Permission::checkMember($member, 'ADMIN'),
                'note' => $note,
            ];
        }, $rows);
    }

    /**
     * Links those the plan says so.
     *
     * @param list<array{status: string, email: string, sub: string, member: ?Member, admin: bool, note: string}> $plan
     * @return int number of members linked
     */
    public function apply(array $plan): int
    {
        $count = 0;
        foreach ($plan as $row) {
            if ($row['status'] === self::LINK && $row['member'] instanceof Member) {
                $row['member']->FriendlyHubSubject = $row['sub'];
                $row['member']->write();
                $count++;
            }
        }
        return $count;
    }

    /**
     * @return array{0: string, 1: ?Member, 2: string}
     */
    private function check(string $email, string $sub): array
    {
        $members = Member::get()->filter('Email:nocase', $email);
        $holder = Member::get()->filter('FriendlyHubSubject', $sub)->first();
        if ($members->count() > 1) {
            return [self::CONFLICT, null, 'several members with this email'];
        }
        $member = $members->first();
        if ($holder instanceof Member) {
            return $member && (int) $member->ID === (int) $holder->ID
                ? [self::LINKED, $holder, '']
                : [self::CONFLICT, $member, 'the identity is linked to member #' . $holder->ID . ' (' . $holder->Email . ')'];
        }
        if (!$member instanceof Member) {
            return [self::UNKNOWN, null, 'no member here; created at the first sign-in'];
        }
        return (string) $member->FriendlyHubSubject === ''
            ? [self::LINK, $member, '']
            : [self::CONFLICT, $member, 'linked to another identity'];
    }
}
