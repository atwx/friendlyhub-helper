<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Oidc;

final class Base64Url
{
    public static function encode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    public static function decode(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
        if ($decoded === false) {
            throw new OidcException('Malformed base64url value.');
        }
        return $decoded;
    }
}
