<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tests;

use Atwx\FriendlyHub\Oidc\Base64Url;
use Atwx\FriendlyHub\Oidc\JwtVerifier;
use Atwx\FriendlyHub\Oidc\OidcException;
use PHPUnit\Framework\TestCase;

class JwtVerifierTest extends TestCase
{
    private const ISSUER = 'https://team.example.org';
    private const CLIENT = 'friendlyplay';

    /** @var \OpenSSLAsymmetricKey */
    private $key;
    private array $jwks;

    protected function setUp(): void
    {
        $this->key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $this->jwks = ['keys' => [$this->jwk($this->key, 'k1')]];
    }

    private function jwk($key, string $kid): array
    {
        $d = openssl_pkey_get_details($key);
        return [
            'kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256', 'kid' => $kid,
            'n' => Base64Url::encode($d['rsa']['n']), 'e' => Base64Url::encode($d['rsa']['e']),
        ];
    }

    private function token(array $override = [], string $alg = 'RS256', string $kid = 'k1', $key = null): string
    {
        $claims = array_replace([
            'iss' => self::ISSUER, 'sub' => 'abc', 'aud' => self::CLIENT,
            'iat' => time(), 'exp' => time() + 300, 'nonce' => 'n0',
        ], $override);
        $input = Base64Url::encode(json_encode(['alg' => $alg, 'typ' => 'JWT', 'kid' => $kid]))
            . '.' . Base64Url::encode(json_encode($claims));
        openssl_sign($input, $sig, $key ?? $this->key, OPENSSL_ALGO_SHA256);
        return $input . '.' . Base64Url::encode($sig);
    }

    private function verify(string $jwt, string $nonce = 'n0'): array
    {
        return (new JwtVerifier())->verify($jwt, $this->jwks, self::ISSUER, self::CLIENT, $nonce);
    }

    public function testAcceptsValidToken(): void
    {
        $this->assertSame('abc', $this->verify($this->token())['sub']);
    }

    /**
     * @dataProvider invalidTokens
     */
    public function testRejects(string $why, callable $make, string $nonce = 'n0'): void
    {
        $this->expectException(OidcException::class);
        $this->verify($make($this), $nonce);
    }

    public static function invalidTokens(): array
    {
        return [
            'wrong issuer' => ['iss', fn (self $t) => $t->token(['iss' => 'https://evil.example'])],
            'wrong audience' => ['aud', fn (self $t) => $t->token(['aud' => 'other'])],
            'expired' => ['exp', fn (self $t) => $t->token(['exp' => time() - 3600])],
            'issued in future' => ['iat', fn (self $t) => $t->token(['iat' => time() + 3600])],
            'wrong nonce' => ['nonce', fn (self $t) => $t->token(), 'other'],
            'no sub' => ['sub', fn (self $t) => $t->token(['sub' => ''])],
            'alg HS256' => ['alg', fn (self $t) => $t->token([], 'HS256')],
            'alg none' => ['none', fn (self $t) => $t->token([], 'none')],
            'unknown kid' => ['kid', fn (self $t) => $t->token([], 'RS256', 'other')],
            'foreign key' => ['sig', fn (self $t) => $t->token([], 'RS256', 'k1', openssl_pkey_new(['private_key_bits' => 2048]))],
            'tampered payload' => ['tamper', function (self $t) {
                [$h, , $s] = explode('.', $t->token());
                return $h . '.' . Base64Url::encode(json_encode(['iss' => self::ISSUER, 'sub' => 'admin', 'aud' => self::CLIENT, 'iat' => time(), 'exp' => time() + 300, 'nonce' => 'n0'])) . '.' . $s;
            }],
            'garbage' => ['garbage', fn () => 'not.a.jwt'],
            'two parts' => ['parts', fn () => 'a.b'],
        ];
    }

    public function testKeyRotationFindsNewKid(): void
    {
        $new = openssl_pkey_new(['private_key_bits' => 2048]);
        $this->jwks = ['keys' => [$this->jwk($this->key, 'k1'), $this->jwk($new, 'k2')]];
        $this->assertSame('abc', $this->verify($this->token([], 'RS256', 'k2', $new))['sub']);
    }
}
