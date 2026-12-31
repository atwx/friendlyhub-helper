<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tests;

use Atwx\FriendlyHub\Security\MemberLinker;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\Security\Member;

class MemberLinkerTest extends SapphireTest
{
    protected $usesDatabase = true;

    private const ANNA = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    private const BEN = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

    private function member(string $email, ?string $sub = null): Member
    {
        $member = Member::create(['Email' => $email, 'FriendlyHubSubject' => $sub]);
        $member->write();
        return $member;
    }

    /**
     * @return list<string>
     */
    private function statuses(string $list): array
    {
        return array_column(MemberLinker::singleton()->plan($list), 'status');
    }

    public function testLinksByEmailOnlyWhenApplied(): void
    {
        $anna = $this->member('Anna@example.org');
        $linker = MemberLinker::singleton();
        $plan = $linker->plan("# comment\n\nRunning task 'x'\nanna@EXAMPLE.org;" . self::ANNA . "\nneu@example.org;" . self::BEN . "\n");
        $this->assertSame([MemberLinker::LINK, MemberLinker::UNKNOWN], array_column($plan, 'status'));
        $this->assertEmpty(Member::get()->byID($anna->ID)->FriendlyHubSubject);

        $this->assertSame(1, $linker->apply($plan));
        $this->assertSame(self::ANNA, Member::get()->byID($anna->ID)->FriendlyHubSubject);
        $this->assertNull(Member::get()->find('Email', 'neu@example.org'), 'creates nobody');
        $this->assertSame([MemberLinker::LINKED], $this->statuses('anna@example.org;' . self::ANNA));
    }

    public function testNeverChangesALinkOrTakesOneOver(): void
    {
        $anna = $this->member('anna@example.org', self::ANNA);
        $this->member('ben@example.org');
        $plan = MemberLinker::singleton()->plan('anna@example.org;' . self::BEN);
        $this->assertSame(MemberLinker::CONFLICT, $plan[0]['status']);
        $this->assertSame(0, MemberLinker::singleton()->apply($plan));
        $this->assertSame(self::ANNA, Member::get()->byID($anna->ID)->FriendlyHubSubject);
        $this->assertSame([MemberLinker::CONFLICT], $this->statuses('ben@example.org;' . self::ANNA));
    }

    public function testRefusesInvalidAndRepeatedLines(): void
    {
        $this->member('anna@example.org');
        $this->assertSame(
            [MemberLinker::INVALID, MemberLinker::INVALID, MemberLinker::INVALID],
            $this->statuses("anna@example.org\nanna;" . self::ANNA . "\nben@example.org;short")
        );
        $this->assertSame(
            [MemberLinker::CONFLICT, MemberLinker::CONFLICT],
            $this->statuses('anna@example.org;' . self::ANNA . "\nanna@example.org;" . self::BEN)
        );
    }

    public function testMarksAdministrators(): void
    {
        $admin = $this->createMemberWithPermission('ADMIN');
        $plan = MemberLinker::singleton()->plan($admin->Email . ';' . self::ANNA);
        $this->assertTrue($plan[0]['admin']);
    }
}
