<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Oidc;

use RuntimeException;

/**
 * Anything that makes a sign-in fail. The message is for logs; people see a generic text.
 */
class OidcException extends RuntimeException
{
}
