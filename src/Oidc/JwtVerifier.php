<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Oidc;

/**
 * Validates RS256 ID tokens against the provider's JWKS. A token is never
 * trusted by its decoded payload alone.
 */
class JwtVerifier
{
    public function __construct(private int $leeway = 60)
    {
    }

    /**
     * @param array{keys?:list<array<string,mixed>>} $jwks
     * @return array<string,mixed> the validated claims
     */
    public function verify(string $jwt, array $jwks, string $issuer, string $clientID, ?string $nonce = null): array
    {
        [$header, $claims] = $this->verifySignature($jwt, $jwks);

        $now = time();
        if (($claims['iss'] ?? null) !== $issuer) {
            throw new OidcException('Bad iss.');
        }
        if (!in_array($clientID, (array) ($claims['aud'] ?? []), true)) {
            throw new OidcException('Bad aud.');
        }
        if (!is_int($claims['exp'] ?? null) || $claims['exp'] < $now - $this->leeway) {
            throw new OidcException('Token expired.');
        }
        if (!is_int($claims['iat'] ?? null) || $claims['iat'] > $now + $this->leeway) {
            throw new OidcException('Bad iat.');
        }
        if ($nonce !== null && !hash_equals($nonce, (string) ($claims['nonce'] ?? ''))) {
            throw new OidcException('Bad nonce.');
        }
        if (!is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            throw new OidcException('Missing sub.');
        }
        return $claims;
    }

    /**
     * @return array{0:array<string,mixed>,1:array<string,mixed>} header and claims
     */
    public function verifySignature(string $jwt, array $jwks): array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw new OidcException('Malformed token.');
        }
        [$h, $p, $s] = $parts;
        try {
            $header = json_decode(Base64Url::decode($h), true, 16, JSON_THROW_ON_ERROR);
            $claims = json_decode(Base64Url::decode($p), true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new OidcException('Malformed token.');
        }
        if (!is_array($header) || !is_array($claims)) {
            throw new OidcException('Malformed token.');
        }
        // Only RS256, whatever the token claims.
        if (($header['alg'] ?? null) !== 'RS256') {
            throw new OidcException('Bad alg.');
        }
        $jwk = $this->findKey($jwks, (string) ($header['kid'] ?? ''));
        $key = openssl_pkey_get_public(self::jwkToPem($jwk));
        if (!$key) {
            throw new OidcException('Unusable signing key.');
        }
        if (openssl_verify($h . '.' . $p, Base64Url::decode($s), $key, OPENSSL_ALGO_SHA256) !== 1) {
            throw new OidcException('Bad signature.');
        }
        return [$header, $claims];
    }

    public function hasKey(array $jwks, string $kid): bool
    {
        foreach ($jwks['keys'] ?? [] as $jwk) {
            if (is_array($jwk) && ($jwk['kid'] ?? null) === $kid) {
                return true;
            }
        }
        return false;
    }

    private function findKey(array $jwks, string $kid): array
    {
        foreach ($jwks['keys'] ?? [] as $jwk) {
            if (is_array($jwk)
                && ($jwk['kid'] ?? null) === $kid
                && ($jwk['kty'] ?? null) === 'RSA'
                && (($jwk['use'] ?? 'sig') === 'sig')
            ) {
                return $jwk;
            }
        }
        throw new OidcException('Unknown kid.');
    }

    /**
     * PEM public key (SubjectPublicKeyInfo) from the modulus and exponent of a JWK.
     */
    public static function jwkToPem(array $jwk): string
    {
        $n = Base64Url::decode((string) ($jwk['n'] ?? ''));
        $e = Base64Url::decode((string) ($jwk['e'] ?? ''));
        if ($n === '' || $e === '') {
            throw new OidcException('Incomplete JWK.');
        }
        $rsaKey = self::der(0x30, self::derInteger($n) . self::derInteger($e));
        $algorithm = self::der(0x30, "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00");
        $spki = self::der(0x30, $algorithm . self::der(0x03, "\x00" . $rsaKey));
        return "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
    }

    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '' || ord($bytes[0]) > 0x7f) {
            $bytes = "\x00" . $bytes;
        }
        return self::der(0x02, $bytes);
    }

    private static function der(int $tag, string $content): string
    {
        $length = strlen($content);
        if ($length < 0x80) {
            $encoded = chr($length);
        } else {
            $bytes = ltrim(pack('N', $length), "\x00");
            $encoded = chr(0x80 | strlen($bytes)) . $bytes;
        }
        return chr($tag) . $encoded . $content;
    }
}
