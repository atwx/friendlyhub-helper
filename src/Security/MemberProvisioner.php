<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Security;

use Atwx\FriendlyHub\Oidc\OidcException;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;

/**
 * Finds or creates the local member for validated ID token claims. Matching is
 * by `sub` only. A new member gets no password. Local roles and groups are
 * never touched.
 */
class MemberProvisioner
{
    use Configurable;
    use Injectable;

    /**
     * Create members for unknown `sub` values. Off: only linked members may sign in.
     */
    private static bool $allow_provisioning = true;

    /**
     * @param array<string,mixed> $claims
     * @throws OidcException when no member may sign in with these claims
     */
    public function memberFor(array $claims): Member
    {
        $sub = (string) ($claims['sub'] ?? '');
        if ($sub === '') {
            throw new OidcException('Missing sub.');
        }
        $member = Member::get()->filter('FriendlyHubSubject', $sub)->first();
        if (!$member instanceof Member) {
            if (!static::config()->get('allow_provisioning')) {
                throw new OidcException('No local member for this friendlyhub identity.');
            }
            $member = $this->create($sub, $claims);
        } else {
            $this->sync($member, $claims);
        }
        $result = $member->validateCanLogin();
        if (!$result->isValid()) {
            throw new OidcException('Member may not sign in: ' . implode('; ', array_column($result->getMessages(), 'message')));
        }
        return $member;
    }

    private function create(string $sub, array $claims): Member
    {
        $email = strtolower(trim((string) ($claims['email'] ?? '')));
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            throw new OidcException('Cannot create a member without an email claim.');
        }
        if (Member::get()->filter('Email', $email)->exists()) {
            // Never take over an existing account by its email address.
            throw new OidcException('A different local member already uses this email address.');
        }
        $member = Member::create([
            'Email' => $email,
            'FirstName' => $this->text($claims['given_name'] ?? ''),
            'Surname' => $this->text($claims['family_name'] ?? ''),
            'FriendlyHubSubject' => $sub,
            'FriendlyHubSyncedAt' => DBDatetime::now()->getValue(),
        ]);
        // Nobody knows this password: not even a hash of the empty string is left over.
        $member->changePassword(bin2hex(random_bytes(32)), false);
        $member->write();
        return $member;
    }

    private function sync(Member $member, array $claims): void
    {
        foreach (['given_name' => 'FirstName', 'family_name' => 'Surname'] as $claim => $field) {
            if (isset($claims[$claim]) && $this->text($claims[$claim]) !== '') {
                $member->$field = $this->text($claims[$claim]);
            }
        }
        $member->FriendlyHubSyncedAt = DBDatetime::now()->getValue();
        $member->write();
    }

    private function text(mixed $value): string
    {
        return is_string($value) ? mb_substr(trim($value), 0, 100) : '';
    }
}
