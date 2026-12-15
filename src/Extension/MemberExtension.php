<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Extension;

use SilverStripe\Core\Extension;
use SilverStripe\ORM\DB;
use SilverStripe\Security\Member;

/**
 * Links a local member to its friendlyhub identity. The `sub` claim is the
 * only key; the email address is never used to match or merge accounts.
 *
 * @property Member|MemberExtension $owner
 * @property ?string $FriendlyHubSubject
 * @property ?string $FriendlyHubSyncedAt
 */
class MemberExtension extends Extension
{
    private static array $db = [
        'FriendlyHubSubject' => 'Varchar(128)',
        'FriendlyHubSyncedAt' => 'Datetime',
        // The apps friendlyhub gave at the last sign-in (Atwx\FriendlyHub\App\SuiteApps).
        'FriendlyHubApps' => 'Text',
    ];

    private static array $indexes = [
        'FriendlyHubSubject' => ['type' => 'unique', 'columns' => ['FriendlyHubSubject']],
    ];

    /**
     * One-off: the module was called friendlyteam-helper and kept the link in `FriendlyTeamSubject`.
     * db:build leaves that column in place (or it is `_obsolete_…` after a cleanup); take the links over
     * so that people already linked are not refused as "email in use". Remove once all sites are built.
     */
    public function onRequireDefaultRecords(): void
    {
        $table = Member::singleton()->baseTable();
        $columns = DB::field_list($table);
        foreach (['FriendlyTeamSubject', '_obsolete_FriendlyTeamSubject'] as $old) {
            if (isset($columns[$old])) {
                DB::query(sprintf(
                    'UPDATE "%1$s" SET "FriendlyHubSubject" = "%2$s"'
                    . ' WHERE "FriendlyHubSubject" IS NULL AND "%2$s" IS NOT NULL AND "%2$s" <> \'\'',
                    $table,
                    $old
                ));
                $count = DB::affected_rows();
                if ($count > 0) {
                    DB::alteration_message(sprintf('%d friendlyhub links taken over from %s', $count, $old), 'changed');
                }
            }
        }
    }

    public function onBeforeWrite(): void
    {
        // Unique index: an empty string would collide, NULL does not.
        if ($this->owner->FriendlyHubSubject === '') {
            $this->owner->FriendlyHubSubject = null;
        }
    }
}
