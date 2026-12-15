<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Tenancy;

use Atwx\FriendlyHub\Control\FriendlyHubController;
use Atwx\FriendlyHub\Oidc\Http;
use Atwx\FriendlyHub\Oidc\OidcClient;
use Atwx\FriendlyHub\Oidc\Settings;
use Atwx\Tenancy\Model\Tenant;
use SilverStripe\Control\Controller;
use SilverStripe\Core\Extension;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;
use Throwable;

/**
 * For sites on atwx/silverstripe-tenancy: a tenant someone creates here while signed in with friendlyhub is
 * reported to friendlyhub, which assigns it to the friendlyhub tenant of that sign-in (only for a person with an
 * admin role of the site there). Its administration can then give people access; without it, the tenant stays
 * the creator's until someone assigns it in friendlyhub.
 *
 * @property Tenant $owner
 */
class TenantCreatedReporter extends Extension
{
    protected function onAfterWrite(): void
    {
        // A new record: write() marks its ID as changed until after onAfterWrite (extensions are shared, so no flag).
        if (!$this->owner->isChanged('ID')) {
            return;
        }
        $member = Security::getCurrentUser();
        $request = Controller::curr()?->getRequest();
        $signedIn = $request && $request->hasSession()
            ? $request->getSession()->get(FriendlyHubController::SESSION_SIGNED_IN_KEY)
            : null;
        $settings = Settings::fromEnvironment();
        $key = trim((string) $this->owner->Slug);
        if (!$member instanceof Member || (string) $member->getField('FriendlyHubSubject') === ''
            || !is_array($signedIn) || empty($signedIn['tenant_id']) || !$settings || $key === ''
        ) {
            return;
        }
        try {
            [$status, $body] = $this->http()->request(
                $this->endpoint($settings),
                [
                    'key' => $key,
                    'title' => (string) $this->owner->Title,
                    'tenant_id' => (string) (int) $signedIn['tenant_id'],
                    'sub' => (string) $member->getField('FriendlyHubSubject'),
                ],
                [$settings->clientID, $settings->clientSecret]
            );
            if ($status < 200 || $status >= 300) {
                error_log(sprintf('friendlyhub did not assign the new tenant %s (HTTP %d): %s', $key, $status, $body));
            }
        } catch (Throwable $exception) {
            error_log('friendlyhub: reporting the new tenant ' . $key . ' failed: ' . $exception->getMessage());
        }
    }

    protected function http(): Http
    {
        return Injector::inst()->get(Http::class);
    }

    private function endpoint(Settings $settings): string
    {
        try {
            return OidcClient::create($settings)->discovery('friendlyhub_app_tenant_endpoint');
        } catch (Throwable $exception) {
            return $settings->issuer . '/oidc/apptenant';
        }
    }
}
