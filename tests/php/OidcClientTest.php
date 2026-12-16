<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tests;

use Atwx\FriendlyHub\Oidc\Base64Url;
use Atwx\FriendlyHub\Oidc\Http;
use Atwx\FriendlyHub\Oidc\OidcClient;
use Atwx\FriendlyHub\Oidc\OidcException;
use Atwx\FriendlyHub\Oidc\Settings;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Psr16Cache;

/**
 * The client against a fake provider: discovery, JWKS and token endpoint answer from memory.
 */
class OidcClientTest extends TestCase
{
    private const ISSUER = 'https://team.example.org';

    private $key;
    private array $tokenClaims = [];

    protected function setUp(): void
    {
        $this->key = openssl_pkey_new(['private_key_bits' => 2048]);
    }

    private function client(?int $tenantID = 7): OidcClient
    {
        $d = openssl_pkey_get_details($this->key);
        $jwks = ['keys' => [[
            'kty' => 'RSA', 'use' => 'sig', 'alg' => 'RS256', 'kid' => 'k1',
            'n' => Base64Url::encode($d['rsa']['n']), 'e' => Base64Url::encode($d['rsa']['e']),
        ]]];
        $test = $this;
        $http = new class ($jwks, $test) extends Http {
            public function __construct(private array $jwks, private OidcClientTest $test)
            {
            }

            public function request(string $url, ?array $form = null, ?array $basicAuth = null, ?string $bearer = null): array
            {
                return match (true) {
                    str_ends_with($url, '/.well-known/openid-configuration') => [200, json_encode([
                        'issuer' => 'https://team.example.org',
                        'authorization_endpoint' => 'https://team.example.org/oidc/authorize',
                        'token_endpoint' => 'https://team.example.org/oidc/token',
                        'jwks_uri' => 'https://team.example.org/oidc/jwks',
                    ])],
                    str_ends_with($url, '/oidc/jwks') => [200, json_encode($this->jwks)],
                    str_ends_with($url, '/oidc/token') => [200, json_encode(['id_token' => $this->test->idToken()])],
                    default => [404, ''],
                };
            }
        };
        return new OidcClient(
            new Settings(self::ISSUER, 'friendlyplay', 'secret', $tenantID, 'https://play.example.org/friendlyhub/callback'),
            $http,
            null,
            new Psr16Cache(new ArrayAdapter())
        );
    }

    public function idToken(array $override = []): string
    {
        $claims = array_replace([
            'iss' => self::ISSUER, 'sub' => 'abc', 'aud' => 'friendlyplay', 'iat' => time(), 'exp' => time() + 300,
            'nonce' => 'n0', 'jti' => bin2hex(random_bytes(8)),
        ], $this->tokenClaims, $override);
        $input = Base64Url::encode(json_encode(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => 'k1']))
            . '.' . Base64Url::encode(json_encode($claims));
        openssl_sign($input, $sig, $this->key, OPENSSL_ALGO_SHA256);
        return $input . '.' . Base64Url::encode($sig);
    }

    public function testAuthorizationNamesTheAppTenantInsteadOfTheTenantID(): void
    {
        $auth = $this->client()->authorization('spielwerk');
        parse_str((string) parse_url($auth['url'], PHP_URL_QUERY), $q);
        $this->assertSame('spielwerk', $q['app_tenant']);
        $this->assertArrayNotHasKey('tenant_id', $q);
    }

    public function testAuthorizationFallsBackToTheFixedTenantID(): void
    {
        parse_str((string) parse_url($this->client()->authorization()['url'], PHP_URL_QUERY), $q);
        $this->assertSame('7', $q['tenant_id']);
        $this->assertArrayNotHasKey('app_tenant', $q);
    }

    public function testAuthorizationWithoutAnyTenantLeavesItToFriendlyHub(): void
    {
        parse_str((string) parse_url($this->client(null)->authorization()['url'], PHP_URL_QUERY), $q);
        $this->assertArrayNotHasKey('tenant_id', $q);
        $this->assertArrayNotHasKey('app_tenant', $q);
        $this->assertSame('friendlyplay', $q['client_id']);
    }

    public function testCodeExchangeWithoutAnyTenantTakesWhatFriendlyHubChose(): void
    {
        $this->tokenClaims = ['tenant_id' => 12];
        $this->assertSame('abc', $this->client(null)->claimsForCode('c', 'v', 'n0')['sub']);
    }

    public function testCodeExchangeChecksTheAppTenantClaim(): void
    {
        $this->tokenClaims = ['app_tenant' => 'spielwerk', 'tenant_id' => 3];
        $this->assertSame('abc', $this->client()->claimsForCode('c', 'v', 'n0', 'spielwerk')['sub']);

        $this->expectException(OidcException::class);
        $this->client()->claimsForCode('c', 'v', 'n0', 'partner');
    }

    public function testCodeExchangeChecksTheTenantIDWithoutAppTenant(): void
    {
        $this->tokenClaims = ['tenant_id' => 7];
        $this->assertSame('abc', $this->client()->claimsForCode('c', 'v', 'n0')['sub']);

        $this->tokenClaims = ['tenant_id' => 8];
        $this->expectException(OidcException::class);
        $this->client()->claimsForCode('c', 'v', 'n0');
    }

    public function testServiceTokenIsAcceptedOnceAndOnlyForItsPurpose(): void
    {
        $client = $this->client();
        $token = $this->idToken(['purpose' => 'tenant-directory', 'nonce' => null]);
        $client->validateServiceToken($token, 'tenant-directory');

        try {
            $client->validateServiceToken($token, 'tenant-directory');
            $this->fail('a token is single-use');
        } catch (OidcException $e) {
            $this->assertStringContainsString('already used', $e->getMessage());
        }
        $this->expectException(OidcException::class);
        $client->validateServiceToken($this->idToken(['purpose' => 'other']), 'tenant-directory');
    }

    public function testServiceTokenForAnotherClientOrLongLivedIsRefused(): void
    {
        $client = $this->client();
        foreach ([['aud' => 'someone-else'], ['exp' => time() + 86400]] as $override) {
            try {
                $client->validateServiceToken($this->idToken($override + ['purpose' => 'tenant-directory']), 'tenant-directory');
                $this->fail('refused');
            } catch (OidcException) {
                $this->addToAssertionCount(1);
            }
        }
    }
}
