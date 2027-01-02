# friendlyhub-helper

"Sign in with friendlyhub" for Silverstripe 6 sites. An OpenID Connect client for
friendlyhub that either adds a login option next to the existing
ones (email and password, Silvergate, Google, …) or replaces the login.

It only talks to the provider's public OIDC endpoints (discovery, authorize, token,
JWKS); nothing of the provider's code or database is used, so it also works for
sites that are not part of the Friendly family.

## Install

```sh
composer require atwx/friendlyhub-helper
vendor/bin/sake db:build --flush   # adds Member.FriendlyHubSubject
```

(Until it is on Packagist, add the VCS repository `https://github.com/atwx/friendlyhub-helper.git`.)

## Configure

Register the site in friendlyhub as a client (redirect URI
`https://<site>/friendlyhub/callback`, App-URL = the site's address), grant the people access, then set:

```dotenv
FRIENDLYHUB_ISSUER="https://friendlyhub.eu"
FRIENDLYHUB_CLIENT_ID="my-site"
FRIENDLYHUB_CLIENT_SECRET="…"
# optional
FRIENDLYHUB_REDIRECT_URI="https://my-site.example/friendlyhub/callback"   # default: <site>/friendlyhub/callback
FRIENDLYHUB_SCOPES="openid profile email"
FRIENDLYHUB_TENANT_ID="1"   # only for a site without tenants of its own
```

A site with a subdomain per tenant and a session cookie shared by all of them (atwx/silverstripe-shared-login) sets
`FRIENDLYHUB_REDIRECT_URI` to one address on its main host; only that one is registered in friendlyhub, and people
come back to the subdomain they started on. Without a shared cookie every host needs its own registered redirect URI.

Without the three required variables the option is not offered at all. The issuer must be
HTTPS (plain HTTP only for `localhost` / `*.ddev.site`).

## Tenants

friendlyhub checks every sign-in against a friendlyhub tenant. Ways to name it:

- **Site without tenants:** set `FRIENDLYHUB_TENANT_ID` (the numeric ID of the friendlyhub tenant).
- **Site built on atwx/silverstripe-tenancy:** use the ready-made `TenancyAppTenants` (tenants = the
  active ones with a slug as key).
- **Other site with tenants of its own** (e.g. one organisation per subdomain): implement
  `Atwx\FriendlyHub\Tenancy\AppTenants` and register it. `currentKey()` returns the key of the site's
  tenant for this sign-in, `tenants()` lists all of them, `lastKey()` names the one the person used last,
  `open()` opens one for them (false if they may not).
  Return `null` from `currentKey()` where the site has no tenant yet (its general login page): then
  friendlyhub takes the tenant the person chose last there, if it gives them access to the app, else the
  first of their tenants that does.

```yaml
SilverStripe\Core\Injector\Injector:
  Atwx\FriendlyHub\Tenancy\AppTenants:
    class: Atwx\FriendlyHub\Tenancy\TenancyAppTenants   # or App\Security\MyAppTenants
```

After the sign-in the helper opens the site's tenant of it (`TenantChooser`): the one the sign-in names,
else of those assigned to the friendlyhub tenant the one the person used last on the site, else the first
by name. `TenancyAppTenants` remembers it in the session and in `Member.LastTenantID` where the site keeps one.

The sign-in then carries `app_tenant=<key>`; friendlyhub finds the tenant it is assigned to. Platform
administrators assign them in friendlyhub (*Anwendungen → the app → Mandanten der App*); the list there
is fetched live from the site at `/friendlyhub/tenants`. friendlyhub asks with a token it signs
itself (short-lived, single-use, for this client only), which the helper checks against friendlyhub's
JWKS, so there is no second secret. Every site tenant belongs to exactly one friendlyhub tenant;
a friendlyhub tenant can have several.

## Roles

friendlyhub hands out roles; what a role may do is decided by the site. The site reports its roles,
friendlyhub fetches them live at `/friendlyhub/roles` (same kind of token as for the tenants), the tenant's
administrators give people roles there, and the ID token carries them as `roles` (only those for this
site, possibly several). On **every** sign-in the site brings the member in line with them.

As soon as a site offers roles, a sign-in needs at least one of them: without one, no member is created
and the sign-in is refused; a member who is already known loses what the roles gave. A site without roles
(the default, `NoAppRoles`) keeps working as before.

**Websites:** `RoleMap`, each role pointing to a Silverstripe group (by its code). What the group may do is
set up once on the site. The member is put exactly into the groups of their roles and taken out of the
other groups of the map; groups outside the map are not touched. A group with ADMIN rights (also inherited
from a parent group or a permission role) is only given for a role marked `admin: true`.

```yaml
Atwx\FriendlyHub\Roles\RoleMap:
  roles:
    administration: { title: 'Administration', group: 'administrators', admin: true }
    redaktion: { title: 'Redaktion', group: 'content-authors' }
    shop: { title: 'Shop-Verwaltung', group: 'shop-managers' }
SilverStripe\Core\Injector\Injector:
  Atwx\FriendlyHub\Roles\AppRoles:
    class: Atwx\FriendlyHub\Roles\RoleMap
```

**Products built on atwx/silverstripe-tenancy:** the ready-made `TenancyRoles`. The roles are those of the
tenant memberships (`TenantMembership.roles`); of several the strongest becomes the role in the tenants of the
sign-in, without one the memberships there are removed (also the last owner's: friendlyhub has the last
word; a warning is logged). The membership gets the hooks `onBeforeFriendlyHubCreate()` and
`onBeforeFriendlyHubRemove()` for what the site keeps beside the role.

```yaml
SilverStripe\Core\Injector\Injector:
  Atwx\FriendlyHub\Roles\AppRoles:
    class: Atwx\FriendlyHub\Roles\TenancyRoles
Atwx\FriendlyHub\Roles\TenancyRoles:
  ranking: [owner, editor, viewer]   # strongest first; default: the order of TenantMembership.roles
```

**Platform staff of friendlyhub** may sign in at the tenant of any customer (`app_tenant`) when one of their own
tenants gives them the site. The claim `platform_sign_in: true` says so: roles and spaces then apply to the
site's tenants of their own tenant (`app_tenants`), no membership is made in the customer's. The site has the
last word: without its permission for all tenants (`TENANCY_ACCESS_ALL` or `ADMIN`) the sign-in is refused.

friendlyhub also names all of the site's tenants the person may use, through any of their friendlyhub
tenants (`all_app_tenants`), and all the site's tenants it knows at all (`managed_app_tenants`);
`TenancyRoles` takes away their memberships in the other tenants it knows. A tenant created on the site
that friendlyhub does not know yet stays.

Roles that give full administration (creating tenants) are marked as such (`admin_roles`); friendlyhub lets
only the administration of its tenant give them. The friendly apps use four roles:

```yaml
Atwx\FriendlyHub\Roles\TenancyRoles:
  ranking: [admin, owner, editor, viewer]   # Admin, Verwaltung, Bearbeitung, Betrachter
  admin_roles: [admin]
```

**New tenants:** a tenant someone creates on the site while signed in with friendlyhub is reported to
friendlyhub (`TenantCreatedReporter`, at `friendlyhub_app_tenant_endpoint` with the site's client
credentials). friendlyhub assigns it to the friendlyhub tenant of that sign-in if the person has an admin
role of the site there, so its administration can give people access.

**Other products:** implement `Atwx\FriendlyHub\Roles\AppRoles` (`roles()` lists them, `apply()` sets
them) and register it the same way.

## Spaces

Spaces are what a site switches between one level below its tenants (in friendlyplay the games). A site
with spaces implements `Atwx\FriendlyHub\Spaces\AppSpaces`: `spaces()` lists them with the key of their
tenant (fetched live at `/friendlyhub/spaces`), `apply()` gets on every sign-in either all spaces
(`all_spaces: true` in the token: all spaces of the tenant, also later ones) or the single ones (`spaces`).
Without spaces given, people see none.

## Icon and description

How the site appears in friendlyhub's list of apps. friendlyhub fetches it from `/friendlyhub/app` (same kind
of token as above) when the app is saved there, and then once a day. It also gets the address that starts
the sign-in (`/friendlyhub/login`) and links its list of apps there, so people signed in to friendlyhub
arrive signed in; someone already signed in on the site is sent on right away.

```yaml
Atwx\FriendlyHub\App\AppInfo:
  icon: '/icons/icon.svg'      # path on the site or absolute https URL; square, SVG or PNG
  description: 'Bestenlisten, Signale und Achievements für Spiele'
```

## App switcher

friendlyhub sends with every sign-in the apps the person may use (`suite_apps`: friendlyhub itself and the
apps they have access to, with the address that signs them in, icon and description); the helper keeps them
on the member (`FriendlyHubApps`). Sites with the app switcher of atwx/silverstripe-frontdesk-kit show only
those to people who signed in with friendlyhub:

```yaml
Atwx\SilverstripeFrontdeskKit\View\FrontdeskAppSwitcher:
  filter: Atwx\FriendlyHub\App\SuiteAppsFilter
```

## Reacting to a sign-in

After a sign-in the member gets `onFriendlyHubSignIn(array $claims)` (an extension hook of `Member`), with the
verified ID token claims: `sub`, `email`, `app_tenant` (the site's tenant key, when the sign-in named one),
`app_tenants` (the site's tenants assigned to the friendlyhub tenant, when it did not), `tenant_id`,
`tenant_name`, `tenant_role` (the person's role in the friendlyhub tenant, e.g. `owner` or `viewer`), `roles`,
`spaces` and `all_spaces`. It runs after the roles and spaces have been applied, for anything beyond them.

## One role or several

friendlyhub offers the roles as boxes (several per person). For a site where a person has one role (e.g. the
four tenant roles of the friendly apps) it offers a choice of one instead:

```yaml
Atwx\FriendlyHub\Control\FriendlyHubController:
  single_role: true
```

Roles from several grants (the person, a group, all members) can still add up; the site applies them as
always (TenancyRoles: the strongest).

## Add or replace

*Add* is the default: a "Sign in with friendlyhub" button on the Silverstripe login page (with
*Keep me signed in*).

*Replace:* the login page is friendlyhub. Opening it sends people straight to friendlyhub, the other ways to
log in are hidden; friendlyhub's login page names the site with a link back (`/friendlyhub/cancel`, which
shows the site's login page once with only the friendlyhub button instead of sending people back again; the
same after a failed sign-in).

```yaml
Atwx\FriendlyHub\Control\FriendlyHubController:
  only_friendlyhub: true
```

Emergency access: `Security/login?local=1` shows the full login page (e.g. for a local administrator when
friendlyhub is down). Silvergate's login does not use the login page and keeps working.

## Behaviour

- The session cookie of the site must be `SameSite=Lax` (`SilverStripe\Control\Session.cookie_samesite`; the
  framework default is `Strict`): friendlyhub sends people back to the callback in a redirect from another
  site, and a `Strict` cookie is not sent then, so `state` and `nonce` would be gone.
- Authorization Code with PKCE (`S256`), one-time `state` and `nonce` in the session
  (valid 10 minutes), `RS256` ID tokens only, checked against the provider's JWKS (cached,
  one refresh on an unknown `kid`) for signature, `iss`, `aud`, `exp`, `iat`, `nonce`, `sub`
  and the tenant (`app_tenant` or `tenant_id`).
- Members are matched by `sub` (`Member.FriendlyHubSubject`), **never** by email. An unknown
  `sub` creates a member without a usable password (`MemberProvisioner.allow_provisioning`,
  default on); if the email already belongs to another member the sign-in is refused.
  Passwords are never taken from the provider; groups only through the roles (see above).
- Failures are logged (`error_log`) and shown as one generic message; there is no fallback
  to a successful login.
- `BackURL` only to local pages.

```yaml
Atwx\FriendlyHub\Security\MemberProvisioner:
  allow_provisioning: false   # only members that are already linked may sign in
Atwx\FriendlyHub\Control\FriendlyHubController:
  remember_login: true        # always "keep me signed in"
  allow_remember: false       # no "Keep me signed in" checkbox next to the button
```

## Sites that already have members

A member who existed before and has the same email address is not taken over at the sign-in; it is refused. Link
them once, by a list from friendlyhub:

```sh
# in friendlyhub: everybody of a tenant, or everybody who may use the app
vendor/bin/sake tasks:friendlyhub-identities --tenant=atw > identities.txt
# on the site: shows what it would do, then does it
vendor/bin/sake tasks:friendlyhub-link-members --file=identities.txt
vendor/bin/sake tasks:friendlyhub-link-members --file=identities.txt --apply
```

Check the output of the dry run first (administrators are marked): whoever has the identity can sign in as that
member. Existing links are never changed.

## Sessions and signing out

- **Length:** a sign-in lasts at most 8 hours (`SessionMiddleware.max_session_hours`), unless the person
  ticked *Keep me signed in* (then Silverstripe's "remember me"). After that a page request goes through the
  sign-in again, which needs no password while the friendlyhub session lasts.
- **Network-wide sign-out:** signing out here sends the person to friendlyhub's `end_session_endpoint` (with
  the ID token as `id_token_hint`, so friendlyhub does not ask again); friendlyhub ends its session and sends
  every app of it a back-channel logout, then the person comes back to
  `FRIENDLYHUB_POST_LOGOUT_REDIRECT_URI` (default: the site's address). Off with
  `Atwx\FriendlyHub\Security\NetworkLogoutExtension.network_logout: false`.
- **Back-channel logout** at `/friendlyhub/backchannel`: friendlyhub ends one session (`sid`) or, when it took
  access away (`access_changed`), all sessions of the person; "remember me" logins are cleared and the
  person's next request here is signed out (`FriendlyHubSession`, `SessionMiddleware`). With access taken away
  the roles and spaces go too: everything when none is left (`has_access: false`), otherwise the memberships
  in tenants no longer named (`all_app_tenants`, roles implementing `TenantScopedRoles` such as
  `TenancyRoles`).
- friendlyhub fills in the back-channel and post-logout addresses itself from `/friendlyhub/app`.

## Tests

The tests need a Silverstripe project (they use its framework and test database):

```sh
vendor/bin/phpunit vendor/atwx/friendlyhub-helper/tests/php
```
