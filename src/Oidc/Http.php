<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Oidc;

/**
 * Server-to-server requests: TLS verified, short timeouts, no redirects.
 */
class Http
{
    /**
     * @param array<string,string> $form      POST fields (null for GET)
     * @param array{0:string,1:string}|null $basicAuth
     * @return array{0:int,1:string} status and body
     */
    public function request(string $url, ?array $form = null, ?array $basicAuth = null, ?string $bearer = null): array
    {
        $handle = curl_init($url);
        if ($handle === false) {
            throw new OidcException('Cannot initialise HTTP request.');
        }
        $headers = ['Accept: application/json'];
        $options = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT => 8,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP,
        ];
        if ($form !== null) {
            $options[CURLOPT_POST] = true;
            $options[CURLOPT_POSTFIELDS] = http_build_query($form);
            $headers[] = 'Content-Type: application/x-www-form-urlencoded';
        }
        if ($basicAuth !== null) {
            // friendlyhub decodes the header as plain "id:secret" (no form-urlencoding).
            $headers[] = 'Authorization: Basic ' . base64_encode($basicAuth[0] . ':' . $basicAuth[1]);
        }
        if ($bearer !== null) {
            $headers[] = 'Authorization: Bearer ' . $bearer;
        }
        $options[CURLOPT_HTTPHEADER] = $headers;
        curl_setopt_array($handle, $options);
        $body = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $error = curl_error($handle);
        curl_close($handle);
        if ($body === false) {
            throw new OidcException('HTTP request failed: ' . $error);
        }
        return [$status, (string) $body];
    }
}
