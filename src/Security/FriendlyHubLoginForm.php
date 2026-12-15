<?php

declare(strict_types=1);

namespace Atwx\FriendlyHub\Security;

use Atwx\FriendlyHub\Control\FriendlyHubController;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Forms\CheckboxField;
use SilverStripe\Forms\FieldList;
use SilverStripe\Forms\FormAction;
use SilverStripe\Forms\HiddenField;
use SilverStripe\Security\LoginForm;

/**
 * A single button that starts the round trip to friendlyhub.
 */
class FriendlyHubLoginForm extends LoginForm
{
    private static array $allowed_actions = ['startFriendlyHub'];

    public function __construct($controller, $authenticatorClass, $name)
    {
        $this->setController($controller);
        $this->setAuthenticatorClass($authenticatorClass);
        parent::__construct($controller, $name, $this->getFormFields(), $this->getFormActions());
        $this->setTemplate(self::class);
    }

    public function getFormFields(): FieldList
    {
        $request = $this->getRequest();
        $backURL = $request->getVar('BackURL') ?: $request->getSession()->get('BackURL');
        $fields = FieldList::create(
            HiddenField::create('AuthenticationMethod', null, $this->getAuthenticatorClass(), $this)
        );
        if (is_string($backURL) && $backURL !== '') {
            $fields->push(HiddenField::create('BackURL', 'BackURL', $backURL));
        }
        if (FriendlyHubController::config()->get('allow_remember')) {
            $fields->push(CheckboxField::create('Remember', _t(self::class . '.REMEMBER', 'Keep me signed in')));
        }
        return $fields;
    }

    public function getFormActions(): FieldList
    {
        return FieldList::create(
            FormAction::create(
                'startFriendlyHub',
                _t(self::class . '.BUTTON', 'Sign in with friendlyhub')
            )->addExtraClass('btn btn-primary w-full')
        );
    }

    public function startFriendlyHub(array $data = []): HTTPResponse
    {
        $backURL = is_string($data['BackURL'] ?? null) ? $data['BackURL'] : '';
        return $this->getController()->redirect(FriendlyHubController::loginLink($backURL, !empty($data['Remember'])));
    }

    public function getAuthenticatorName(): string
    {
        return _t(FriendlyHubAuthenticator::class . '.TITLE', 'friendlyhub');
    }
}
