<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Model;

use SilverStripe\ORM\DataObject;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;

/**
 * A sign-in on this site with friendlyhub, by friendlyhub's session ID (`sid`). friendlyhub ends it with a
 * back-channel logout; the next request of that browser is then signed out (SessionMiddleware).
 *
 * @property string $SID
 * @property bool $Revoked
 * @property int $MemberID
 */
class FriendlyHubSession extends DataObject
{
    private static string $table_name = 'FriendlyHubSession';

    private static array $db = [
        'SID' => 'Varchar(128)',
        'Revoked' => 'Boolean',
    ];

    private static array $has_one = [
        'Member' => Member::class,
    ];

    private static array $indexes = [
        'SID' => true,
    ];

    /**
     * Days after which old records are removed.
     */
    private static int $keep_days = 30;

    public static function start(Member $member, string $sid): void
    {
        if ($sid === '') {
            return;
        }
        $before = date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() - static::config()->get('keep_days') * 86400);
        static::get()->filter(['MemberID' => (int) $member->ID, 'Created:LessThan' => $before])->removeAll();
        // A new sign-in in a friendlyhub session that ended here before (e.g. after other roles were given, which
        // signs people out so the next sign-in brings them): friendlyhub just confirmed it with fresh tokens, so it
        // counts again. Left ended, the next request would sign the person out again, in a loop.
        $session = static::get()->filter(['SID' => $sid, 'MemberID' => (int) $member->ID])->first();
        if ($session instanceof static) {
            if ($session->Revoked) {
                $session->Revoked = false;
                $session->write();
            }
            return;
        }
        static::create(['SID' => $sid, 'MemberID' => (int) $member->ID, 'Revoked' => false])->write();
    }

    public static function isRevoked(string $sid, int $memberID): bool
    {
        return static::get()->filter(['SID' => $sid, 'MemberID' => $memberID, 'Revoked' => true])->exists();
    }

    /**
     * Ends one sign-in (by sid) or all of the member's.
     */
    public static function revoke(Member $member, string $sid = ''): void
    {
        $sessions = static::get()->filter(['MemberID' => (int) $member->ID, 'Revoked' => false]);
        if ($sid !== '') {
            $sessions = $sessions->filter('SID', $sid);
        }
        foreach ($sessions as $session) {
            $session->Revoked = true;
            $session->write();
        }
    }
}
