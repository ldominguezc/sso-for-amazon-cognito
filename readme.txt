=== Poolgate – SSO for Amazon Cognito ===
Contributors: ldominguezc
Tags: cognito, sso, oauth, openid connect, login
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 2.1.3
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Log in to WordPress with your Amazon Cognito user pool and turn Cognito groups into WordPress roles.

== Description ==

Poolgate adds a "Continue with Cognito" button to the WordPress login page. Users sign in on your user pool's Hosted UI (OAuth 2.0 / OpenID Connect) and come back logged in to WordPress, with roles that match their Cognito groups.

**Features**

* Authorization code flow with PKCE and a browser-bound `state`.
* ID token checks: audience, issuer (when the user pool ID is set), token use and expiry.
* Links existing WordPress users by verified email; optionally creates accounts for new Cognito users (off by default).
* Each Cognito group becomes a WordPress role; missing roles can be created automatically.
* Privileged roles (any role that can do more than read) are never given from a group unless a site administrator allows it.
* Default role for users without groups.
* Optional Cognito-only login page that hides the WordPress username and password form.
* Logs the user out of the Hosted UI when they log out of WordPress.
* Stores the user's Cognito attributes as user meta (`ssoac_*`).
* Customizable button, title and helper texts. Translation ready.
* Hooks for developers (see FAQ).

This plugin is not affiliated with or endorsed by Amazon Web Services. Amazon Cognito is a trademark of Amazon.com, Inc. or its affiliates.

= External service =

This plugin connects to **Amazon Cognito**, a service provided by Amazon Web Services, to authenticate users. It is required for the plugin to work.

* When a user clicks the login button, their browser is sent to the Hosted UI domain you configure (`https://<your-domain>.auth.<region>.amazoncognito.com/oauth2/authorize`).
* After they sign in, your site sends the authorization code, your app client ID and secret to `/oauth2/token`, and the access token to `/oauth2/userInfo`, to get the user's email, name, groups and other attributes.
* When a Cognito user logs out of WordPress, their browser is sent to `/logout` on the same domain.

No data is sent until you configure the plugin and a user chooses to log in with Cognito. See the [AWS Customer Agreement](https://aws.amazon.com/agreement/), the [AWS Service Terms](https://aws.amazon.com/service-terms/) and the [AWS Privacy Notice](https://aws.amazon.com/privacy/).

== Installation ==

1. Install the plugin from **Plugins → Add New**, or upload the `poolgate-sso-for-amazon-cognito` folder to `/wp-content/plugins/`.
2. Activate it.
3. Go to **Settings → Poolgate SSO**. Copy the **Allowed callback URL** and **Allowed sign-out URL** shown at the bottom of the page.
4. In the AWS console, open **Amazon Cognito → User pools → your pool**:
    * Make sure the pool has a domain (Cognito domain or custom domain).
    * In **App clients**, open (or create) a confidential app client.
    * In its login pages settings, add the callback and sign-out URLs from step 3, choose the **Authorization code grant**, and enable the **openid**, **email** and **profile** scopes.
5. Back in WordPress, fill in the Cognito domain, app client ID and secret, region and user pool ID, tick **Enable** and save.
6. Log out and test the "Continue with Cognito" button before you turn on **Cognito only**.

== Frequently Asked Questions ==

= Does it work with existing WordPress users? =

Yes. If a user with the same email exists, it is linked to the Cognito user the first time they log in. The email must be verified in Cognito.

= How are roles assigned? =

On every login the user's roles are synced with the roles whose slug matches their Cognito groups ("Premium Users" → `premium_users`). Users with no matching group get the default role.

Privileged roles, meaning any role with a capability beyond reading (Administrator, Editor, Author, Contributor, and roles from other plugins such as Shop manager), are protected: a Cognito group never grants one, and a user who already has one keeps it. A site administrator can allow specific privileged roles in **Settings → Poolgate SSO** if they fully control who can join the matching Cognito group. That only applies to accounts created in WordPress: accounts the plugin created never get a privileged role from a group.

To keep the roles of some users untouched, return `false` from the `ssoac_manage_user_roles` filter.

= Does it create WordPress accounts? =

Only if you turn on **Create accounts**. It is off by default, so only existing WordPress users (matched by verified email) can log in. Accounts are created with the core `wp_insert_user()` function, only after the login passed every check (including the core `authenticate` filter used by security plugins), and never get a privileged role, even one the administrator allowed for groups. They get a random password and cannot use password reset, so they can only log in through Amazon Cognito.

= How are Cognito users matched to WordPress accounts? =

By their Cognito user ID (`sub`), saved on the first login. An existing account that isn't linked yet is linked by its verified email. An account already linked to another Cognito user is never matched by email, so an address reassigned in Cognito can't open the old account. To unlink an account (for example after moving to a new user pool), delete its `ssoac_sub` user meta: `wp user meta delete <user-id> ssoac_sub`.

= I locked myself out with "Cognito only". How do I get back in? =

Add `define( 'SSOAC_SHOW_WP_LOGIN', true );` to `wp-config.php`. The WordPress login form comes back until you remove the line.

= I get an "invalid_scope" error. =

The scopes in the plugin settings are not enabled in your app client. Enable them in Cognito, or remove them from **OAuth scopes**.

= Does "Cognito only" block password logins completely? =

No. It hides the form on `wp-login.php`; other ways to log in with a password (XML-RPC, application passwords, other plugins) keep working. Disable them separately if you need to.

= Which hooks are available? =

* `ssoac_require_verified_email` (filter, default `true`).
* `ssoac_allow_user_creation` (filter, default: the **Create accounts** setting).
* `ssoac_allowed_privileged_roles` (filter): privileged roles that groups may grant.
* `ssoac_authenticate` (filter): return a `WP_Error` to block a Cognito login. Runs before any account is created or changed; receives the existing user or `null`.
* `ssoac_link_by_email` (filter): return `false` to stop linking existing accounts by email.
* `ssoac_safe_capabilities` (filter): capabilities a role may have and still be given from a group (default `read`, `level_0`).
* `ssoac_allow_password_reset` (filter): return `true` to let accounts created by the plugin reset their password.
* `ssoac_manage_user_roles` (filter, default `true`).
* `ssoac_user_roles` (filter): change the roles given to a user.
* `ssoac_user_authenticated` (action): runs after a Cognito login, with the user, the attributes and the groups.
* The core `login_redirect` filter is applied after login.

= I used version 1.x ("Cognito Authentication"). =

Version 2.0 copies your 1.x settings and user data the first time it runs. Deactivate the old plugin before activating this one. The callback URL changed from `?cognito_auth=callback` to `?ssoac=callback`: add the new URL (shown in the settings page) to your app client's allowed callback URLs.

== Changelog ==

= 2.1.3 =
* Security: accounts created by the plugin never get a privileged role from a Cognito group, even one a site administrator allowed. Allowed privileged roles only apply to accounts created in WordPress.

= 2.1.2 =
* Security: an account already linked to a Cognito user is never matched by email for a different Cognito user.
* Security: any role with a capability beyond reading (for example plugin roles with `manage_woocommerce`) is now privileged.
* New filters `ssoac_link_by_email` and `ssoac_safe_capabilities`.

= 2.1.1 =
* Security: a Cognito login now goes through the core `authenticate` filter, so security plugins (login lockouts, blocked users) apply to it.
* Security: accounts are created only after every check passed; the `ssoac_authenticate` filter runs before anything is created or changed.
* Security: accounts created by the plugin cannot use password reset (filter `ssoac_allow_password_reset`).
* Security: roles that can write, publish or upload content (Author, Contributor…) are now privileged too and need a site administrator's permission.

= 2.1.0 =
* Renamed to Poolgate – SSO for Amazon Cognito (slug `poolgate-sso-for-amazon-cognito`). Settings are kept.
* Security: Cognito groups can no longer grant privileged roles (Administrator, Editor…) unless a site administrator allows them; existing privileged roles are never removed.
* Security: creating WordPress accounts for new Cognito users is now an opt-in setting, off by default.
* Security: the login link is protected with a nonce.
* Security: stricter validation of the Cognito domain.
* New filters `ssoac_authenticate` and `ssoac_allowed_privileged_roles`.

= 2.0.0 =
* Renamed to SSO for Amazon Cognito; new `ssoac_` prefix. Settings and user meta from 1.x are copied automatically.
* Security: TLS certificates are verified on every request to Cognito.
* Security: PKCE and a random, cookie-bound `state` on the login flow.
* Security: ID token audience, issuer, token use and expiry are checked.
* Security: only verified emails can log in or be linked to existing users.
* Security: no personal data or tokens in the error log.
* Users are also matched by their Cognito `sub`.
* Cognito attributes are stored as `ssoac_*` user meta and no longer overwrite core meta such as `locale` or `nickname`.
* App client secret is optional (public clients) and no longer shown in the settings page.
* Respects `redirect_to` after login.
* Emergency switch `SSOAC_SHOW_WP_LOGIN`.
* Settings are sanitized; scripts and styles are enqueued; all strings are translatable.
* Fixed: activation defaults were never saved.

= 1.2.0 =
* Login screen customization, Cognito-only login, better error messages.

= 1.1.0 =
* Customizable titles, button text and descriptions.

= 1.0.0 =
* First version.

== Upgrade Notice ==

= 2.1.3 =
Security hardening. Accounts created by the plugin only get roles that can do no more than read.

= 2.1.2 =
Security hardening. Cognito groups only give roles that can do more than read if you allow them in Settings → Poolgate SSO.

= 2.1.1 =
Security hardening. Cognito groups no longer give the Author or Contributor role unless you allow it in Settings → Poolgate SSO.

= 2.1.0 =
New name and safer defaults. Creating accounts for new Cognito users is now off by default: turn on **Create accounts** if you need it.

= 2.0.0 =
New name and security fixes. Deactivate "Cognito Authentication" 1.x, activate this plugin (settings are copied) and add the new callback URL to your Cognito app client.
