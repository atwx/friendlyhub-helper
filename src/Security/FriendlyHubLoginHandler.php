<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Security;

use SilverStripe\Control\Controller;
use SilverStripe\Control\RequestHandler;

class FriendlyHubLoginHandler extends RequestHandler
{
    private static array $url_handlers = [
        '' => 'login',
    ];

    private static array $allowed_actions = [
        'login',
        'LoginForm',
    ];

    public function __construct(private string $link, private FriendlyHubAuthenticator $authenticator)
    {
        parent::__construct();
    }

    public function link($action = null): string
    {
        return $action ? Controller::join_links($this->link, $action) : $this->link;
    }

    public function login(): array
    {
        return ['Form' => $this->loginForm()];
    }

    public function loginForm(): FriendlyHubLoginForm
    {
        return FriendlyHubLoginForm::create($this, get_class($this->authenticator), 'LoginForm');
    }
}
