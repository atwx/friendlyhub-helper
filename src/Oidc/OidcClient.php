<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Oidc;

use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Core\Injector\Injector;
use Psr\SimpleCache\CacheInterface;

/**
 * The protocol side: discovery, authorization URL with PKCE, code exchange and
 * ID token validation. Knows nothing about members or sessions.
 */
class OidcClient
{
    public const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    private string $lastIdToken = '';

    use Injectable;

    public function __construct(
        private Settings $settings,
        private ?Http $http = null,
        private ?JwtVerifier $verifier = null,
        private ?CacheInterface $cache = null
    ) {
        $this->http ??= new Http();
        $this->verifier ??= new JwtVerifier();
    }

    public function settings(): Settings
    {
        return $this->settings;
    }

    /**
     * @return array{state:string,nonce:string,verifier:string,url:string}
     */
    public function authorization(?string $appTenantKey = null): array
    {
        if ($appTenantKey !== null && $appTenantKey !== '') {
            // The site's own tenant; friendlyhub maps it to its tenant.
            // `platform_sign_in`: this version knows the claim of the same name (FriendlyHubController::callback()).
            $tenant = ['app_tenant' => $appTenantKey, 'platform_sign_in' => '1'];
        } elseif ($this->settings->tenantID !== null) {
            $tenant = ['tenant_id' => $this->settings->tenantID];
        } else {
            // The site names no tenant (e.g. its general login page): friendlyhub takes the first of the
            // person's tenants that gives them access to this app.
            $tenant = [];
        }
        $state = Base64Url::encode(random_bytes(32));
        $nonce = Base64Url::encode(random_bytes(32));
        $verifier = Base64Url::encode(random_bytes(48));
        $query = http_build_query([
            'response_type' => 'code',
            'client_id' => $this->settings->clientID,
            'redirect_uri' => $this->settings->redirectURI,
            'scope' => $this->settings->scopes,
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => Base64Url::encode(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
        ] + $tenant, '', '&', PHP_QUERY_RFC3986);
        $endpoint = $this->discovery('authorization_endpoint');
        return [
            'state' => $state,
            'nonce' => $nonce,
            'verifier' => $verifier,
            'url' => $endpoint . (str_contains($endpoint, '?') ? '&' : '?') . $query,
        ];
    }

    /**
     * Swaps the code for tokens and returns the validated ID token claims.
     *
     * @return array<string,mixed>
     */
    public function claimsForCode(string $code, string $codeVerifier, string $nonce, ?string $appTenantKey = null): array
    {
        [$status, $body] = $this->http->request(
            $this->discovery('token_endpoint'),
            [
                'grant_type' => 'authorization_code',
                'code' => $code,
                'redirect_uri' => $this->settings->redirectURI,
                'code_verifier' => $codeVerifier,
            ],
            [$this->settings->clientID, $this->settings->clientSecret]
        );
        $tokens = json_decode($body, true);
        if ($status !== 200 || !is_array($tokens) || !is_string($tokens['id_token'] ?? null)) {
            throw new OidcException('Token exchange failed (HTTP ' . $status . ').');
        }
        $claims = $this->validateIdToken($tokens['id_token'], $nonce);
        $this->lastIdToken = $tokens['id_token'];
        if ($appTenantKey !== null && $appTenantKey !== '') {
            if (!hash_equals($appTenantKey, (string) ($claims['app_tenant'] ?? ''))) {
                throw new OidcException('ID token belongs to another tenant.');
            }
        } elseif ($this->settings->tenantID !== null && $this->settings->tenantID !== (int) ($claims['tenant_id'] ?? 0)) {
            throw new OidcException('ID token belongs to another tenant.');
        }
        return $claims;
    }

    /**
     * Token friendlyhub sends when it asks this site for its tenants: signed by friendlyhub,
     * for this client, short-lived and single-use. Throws when it is not valid.
     */
    public function validateServiceToken(string $jwt, string $purpose): void
    {
        $claims = $this->validateIdToken($jwt, null);
        if (($claims['purpose'] ?? null) !== $purpose
            || ($claims['exp'] - $claims['iat']) > 300
            || !is_string($claims['jti'] ?? null) || $claims['jti'] === ''
        ) {
            throw new OidcException('Not a ' . $purpose . ' token.');
        }
        $cache = $this->cache();
        $key = 'friendlyhub_jti_' . hash('sha256', $claims['jti']);
        if ($cache->has($key)) {
            throw new OidcException('Token already used.');
        }
        $cache->set($key, 1, 600);
    }

    /**
     * The ID token of the last claimsForCode() (kept for the logout at friendlyhub, as id_token_hint).
     */
    public function lastIdToken(): string
    {
        return $this->lastIdToken;
    }

    /**
     * A back-channel logout token of friendlyhub (OpenID Connect Back-Channel Logout 1.0): signed for this client,
     * with the logout event, sub or sid, no nonce, recent and single-use.
     */
    public function validateLogoutToken(string $jwt): array
    {
        $claims = $this->validateIdToken($jwt, null);
        $events = $claims['events'] ?? null;
        if (!is_array($events) || !array_key_exists(self::LOGOUT_EVENT, $events)
            || array_key_exists('nonce', $claims)
            || abs(time() - (int) $claims['iat']) > 300
            || !is_string($claims['jti'] ?? null) || $claims['jti'] === ''
        ) {
            throw new OidcException('Not a logout token.');
        }
        $cache = $this->cache();
        $key = 'friendlyhub_jti_' . hash('sha256', $claims['jti']);
        if ($cache->has($key)) {
            throw new OidcException('Token already used.');
        }
        $cache->set($key, 1, 600);
        return $claims;
    }

    public function validateIdToken(string $jwt, ?string $nonce): array
    {
        $jwks = $this->jwks(false);
        $kid = (string) (json_decode(Base64Url::decode(explode('.', $jwt)[0]), true)['kid'] ?? '');
        if (!$this->verifier->hasKey($jwks, $kid)) {
            // Key rotation: one refresh per token, then fail.
            $jwks = $this->jwks(true);
        }
        return $this->verifier->verify(
            $jwt,
            $jwks,
            $this->discovery('issuer'),
            $this->settings->clientID,
            $nonce
        );
    }

    /**
     * A value from the discovery document (cached for an hour).
     */
    public function discovery(string $key): string
    {
        $document = $this->fetchJson($this->settings->issuer . '/.well-known/openid-configuration', 'discovery', 3600);
        if (rtrim((string) ($document['issuer'] ?? ''), '/') !== $this->settings->issuer) {
            throw new OidcException('Discovery issuer mismatch.');
        }
        $value = (string) ($document[$key] ?? '');
        if ($value === '') {
            throw new OidcException('Discovery lacks ' . $key . '.');
        }
        return $key === 'issuer' ? rtrim($value, '/') : $value;
    }

    private function jwks(bool $refresh): array
    {
        return $this->fetchJson($this->discovery('jwks_uri'), 'jwks', 600, $refresh);
    }

    private function fetchJson(string $url, string $name, int $ttl, bool $refresh = false): array
    {
        $this->settings->assertSecureIssuer();
        $cache = $this->cache();
        $key = 'friendlyhub_' . $name . '_' . hash('sha256', $url);
        if (!$refresh) {
            $cached = $cache->get($key);
            if (is_array($cached)) {
                return $cached;
            }
        }
        [$status, $body] = $this->http->request($url);
        $data = json_decode($body, true);
        if ($status !== 200 || !is_array($data)) {
            throw new OidcException('Cannot load ' . $name . ' (HTTP ' . $status . ').');
        }
        $cache->set($key, $data, $ttl);
        return $data;
    }

    private function cache(): CacheInterface
    {
        return $this->cache ??= Injector::inst()->get(CacheInterface::class . '.FriendlyHub');
    }
}
