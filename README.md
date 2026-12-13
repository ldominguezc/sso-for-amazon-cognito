# SSO for Amazon Cognito

A WordPress plugin to log in with an **Amazon Cognito** user pool (Hosted UI, OAuth 2.0 / OpenID Connect) and turn **Cognito groups into WordPress roles**.

- Authorization code flow with **PKCE** and a cookie-bound `state`
- ID token checks: audience, issuer, token use, expiry
- Creates users on first login, or links existing users by **verified** email
- Cognito group → WordPress role, with optional automatic role creation
- Optional **Cognito-only** login page, with an emergency switch
- Logs the user out of the Hosted UI too
- Translation ready, no dependencies, PHP 7.4+, WordPress 5.8+

> Not affiliated with or endorsed by Amazon Web Services.

## Install

**From WordPress.org** (once it's approved): Plugins → Add New → search "SSO for Amazon Cognito".

**From GitHub:** download the [latest release](https://github.com/ldominguezc/sso-for-amazon-cognito/releases) zip, or:

```bash
cd wp-content/plugins
git clone https://github.com/ldominguezc/sso-for-amazon-cognito.git
```

Then activate it and open **Settings → Amazon Cognito SSO**.

## Set up Amazon Cognito

1. In the AWS console, open **Amazon Cognito → User pools** and pick (or create) a pool. It needs a domain (Cognito domain or custom domain).
2. In **App clients**, create or open a confidential app client.
3. In its login pages settings:
   - **Allowed callback URL:** `https://your-site.com/?ssoac=callback` (the settings page shows the exact URL)
   - **Allowed sign-out URL:** `https://your-site.com/`
   - **OAuth grant type:** Authorization code grant
   - **OpenID Connect scopes:** `openid`, `email`, `profile`
4. In WordPress, fill in the domain, client ID, client secret, region and user pool ID, tick **Enable** and save.
5. Log out and test the button before turning on **Cognito only**.

## How roles work

On every login the user's roles are replaced by the WordPress roles whose slug matches their Cognito groups:

| Cognito group | WordPress role |
|---|---|
| `editor` | `editor` (core role) |
| `Premium Users` | `premium_users` (created with Subscriber capabilities if missing) |
| *(none)* | the default role from the settings |

A group named `administrator` gives full admin rights, so restrict who can join it in Cognito.

## Locked out?

If you enabled **Cognito only** and Cognito is unavailable, add this to `wp-config.php`:

```php
define( 'SSOAC_SHOW_WP_LOGIN', true );
```

## Hooks

| Hook | Type | Use |
|---|---|---|
| `ssoac_require_verified_email` | filter | Default `true`. |
| `ssoac_allow_user_creation` | filter | Return `false` to let in only existing WordPress users. |
| `ssoac_manage_user_roles` | filter | Return `false` to leave a user's roles alone. |
| `ssoac_user_roles` | filter | Change the roles given to a user. |
| `ssoac_user_authenticated` | action | `( WP_User $user, array $attributes, array $groups )` after a Cognito login. |
| `login_redirect` | core filter | Where to send the user after login. |

Example: keep administrators' roles untouched.

```php
add_filter( 'ssoac_manage_user_roles', function ( $manage, $user_id ) {
	return ! user_can( $user_id, 'manage_options' );
}, 10, 2 );
```

## User meta

Cognito attributes are saved as `ssoac_<attribute>` (for example `ssoac_sub`, `ssoac_email_verified`, `ssoac_phone_number`), plus `ssoac_groups`, `ssoac_authenticated` and `ssoac_last_sync`.

## Upgrading from 1.x ("Cognito Authentication")

Version 2.0 copies your old `cognito_*` settings and user meta to the new `ssoac_*` names. Deactivate the old plugin, activate this one, and **add the new callback URL** (`?ssoac=callback`) to your app client.

## Security

Found a vulnerability? Please don't open a public issue: use GitHub's [private vulnerability reporting](https://github.com/ldominguezc/sso-for-amazon-cognito/security/advisories/new).

## License

[GPL-2.0-or-later](LICENSE)
