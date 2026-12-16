<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Oidc;

use SilverStripe\Core\Environment;

/**
 * Client settings, read from the environment (secrets never go into YAML):
 *
 *   FRIENDLYHUB_ISSUER, FRIENDLYHUB_CLIENT_ID, FRIENDLYHUB_CLIENT_SECRET,
 *   optional FRIENDLYHUB_TENANT_ID (a site without tenants of its own),
 *   optional FRIENDLYHUB_REDIRECT_URI,
 *   FRIENDLYHUB_POST_LOGOUT_REDIRECT_URI, FRIENDLYHUB_SCOPES.
 */
class Settings
{
    public function __construct(
        public readonly string $issuer,
        public readonly string $clientID,
        public readonly string $clientSecret,
        public readonly ?int $tenantID,
        public readonly string $redirectURI,
        public readonly string $scopes = 'openid profile email'
    ) {
    }

    public static function fromEnvironment(): ?self
    {
        $issuer = rtrim(trim((string) Environment::getEnv('FRIENDLYHUB_ISSUER')), '/');
        $clientID = trim((string) Environment::getEnv('FRIENDLYHUB_CLIENT_ID'));
        $secret = (string) Environment::getEnv('FRIENDLYHUB_CLIENT_SECRET');
        $tenant = trim((string) Environment::getEnv('FRIENDLYHUB_TENANT_ID'));
        if ($issuer === '' || $clientID === '' || $secret === '' || ($tenant !== '' && !ctype_digit($tenant))) {
            return null;
        }
        $redirect = trim((string) Environment::getEnv('FRIENDLYHUB_REDIRECT_URI'));
        if ($redirect === '') {
            $redirect = \SilverStripe\Control\Director::absoluteURL('friendlyhub/callback');
        }
        $scopes = trim((string) Environment::getEnv('FRIENDLYHUB_SCOPES')) ?: 'openid profile email';
        $scopeList = preg_split('/\s+/', $scopes) ?: [];
        if (!in_array('openid', $scopeList, true)) {
            array_unshift($scopeList, 'openid');
        }
        return new self($issuer, $clientID, $secret, $tenant === '' ? null : (int) $tenant, $redirect, implode(' ', $scopeList));
    }

    public static function isConfigured(): bool
    {
        return self::fromEnvironment() !== null;
    }

    /**
     * HTTPS is required; plain HTTP only for loopback hosts in development.
     */
    public function assertSecureIssuer(): void
    {
        $parts = parse_url($this->issuer);
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = strtolower((string) ($parts['host'] ?? ''));
        $loopback = in_array($host, ['localhost', '127.0.0.1', '::1'], true) || str_ends_with($host, '.ddev.site');
        if (!is_array($parts) || $host === '' || isset($parts['query']) || isset($parts['fragment'])
            || ($scheme !== 'https' && !($scheme === 'http' && $loopback))
        ) {
            throw new OidcException('FRIENDLYHUB_ISSUER must be an HTTPS URL.');
        }
    }
}
