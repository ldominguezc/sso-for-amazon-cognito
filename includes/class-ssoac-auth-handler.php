<?php
/**
 * Login flow: redirect to Cognito, handle the callback, create or update the user.
 *
 * @package Poolgate_SSO_For_Amazon_Cognito
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Handles the OAuth 2.0 authorization code flow.
 */
class SSOAC_Auth_Handler {

	const STATE_COOKIE = 'ssoac_state';
	const STATE_TTL    = 600;

	/**
	 * Cognito client.
	 *
	 * @var SSOAC_Client
	 */
	private $client;

	/**
	 * Role manager.
	 *
	 * @var SSOAC_Role_Manager
	 */
	private $role_manager;

	/**
	 * Constructor.
	 */
	public function __construct() {
		$this->client       = new SSOAC_Client();
		$this->role_manager = new SSOAC_Role_Manager();
	}

	/**
	 * Callback URL to register in the Cognito app client.
	 *
	 * @return string
	 */
	public static function get_callback_url() {
		return add_query_arg( 'ssoac', 'callback', home_url( '/' ) );
	}

	/**
	 * URL that starts the login.
	 *
	 * @param string $redirect_to Optional URL to return to after login.
	 * @return string
	 */
	public static function get_login_url( $redirect_to = '' ) {
		$args = array(
			'ssoac'    => 'login',
			'_wpnonce' => wp_create_nonce( 'ssoac_login' ),
		);
		if ( $redirect_to ) {
			$args['redirect_to'] = rawurlencode( $redirect_to );
		}
		return add_query_arg( $args, home_url( '/' ) );
	}

	/**
	 * Redirects the browser to the Cognito Hosted UI.
	 *
	 * @param string $redirect_to Where to go after a successful login.
	 */
	public function initiate_login( $redirect_to = '' ) {
		if ( ! get_option( 'ssoac_auth_enabled' ) || ! $this->client->is_configured() ) {
			wp_die( esc_html__( 'Amazon Cognito login is not enabled or not configured.', 'poolgate-sso-for-amazon-cognito' ), '', array( 'response' => 403 ) );
		}

		$state         = wp_generate_password( 32, false );
		$code_verifier = wp_generate_password( 64, false );
		$challenge     = SSOAC_Client::base64url_encode( hash( 'sha256', $code_verifier, true ) );

		set_transient(
			'ssoac_state_' . $state,
			array(
				'verifier'    => $code_verifier,
				'redirect_to' => wp_validate_redirect( $redirect_to, '' ),
			),
			self::STATE_TTL
		);

		// Bind the state to this browser so a callback cannot be replayed elsewhere.
		setcookie(
			self::STATE_COOKIE,
			$state,
			array(
				'expires'  => time() + self::STATE_TTL,
				'path'     => COOKIEPATH ? COOKIEPATH : '/',
				'domain'   => COOKIE_DOMAIN,
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);

		nocache_headers();
		wp_redirect( $this->client->get_authorization_url( self::get_callback_url(), $state, $challenge ) ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- External Cognito domain.
		exit;
	}

	/**
	 * Shows an error returned by Cognito on the callback.
	 *
	 * @param string $error             OAuth error code.
	 * @param string $error_description Description sent by Cognito.
	 */
	public function handle_error( $error, $error_description ) {
		ssoac_log( 'Authorization error: ' . $error );

		$message  = '<h1>' . esc_html__( 'Amazon Cognito authentication error', 'poolgate-sso-for-amazon-cognito' ) . '</h1>';
		$message .= '<p><strong>' . esc_html__( 'Error:', 'poolgate-sso-for-amazon-cognito' ) . '</strong> <code>' . esc_html( $error ) . '</code></p>';

		switch ( $error ) {
			case 'invalid_scope':
				$message .= '<p>' . esc_html__( 'The requested OAuth scopes are not enabled in your Cognito app client.', 'poolgate-sso-for-amazon-cognito' ) . '</p>';
				$message .= '<ol>';
				$message .= '<li>' . esc_html__( 'In the AWS console, open Amazon Cognito → User pools → your user pool → App clients.', 'poolgate-sso-for-amazon-cognito' ) . '</li>';
				$message .= '<li>' . esc_html__( 'In the app client’s login pages settings, enable the OpenID Connect scopes openid, email and profile.', 'poolgate-sso-for-amazon-cognito' ) . '</li>';
				$message .= '<li>' . esc_html__( 'Or, in WordPress, reduce the scopes in Settings → Poolgate SSO.', 'poolgate-sso-for-amazon-cognito' ) . '</li>';
				$message .= '</ol>';
				break;
			case 'unauthorized_client':
				$message .= '<p>' . esc_html__( 'Unauthorized client. Check the client ID and secret in Settings → Poolgate SSO.', 'poolgate-sso-for-amazon-cognito' ) . '</p>';
				break;
			case 'access_denied':
				$message .= '<p>' . esc_html__( 'Access was denied by the user or the user pool.', 'poolgate-sso-for-amazon-cognito' ) . '</p>';
				break;
			default:
				if ( '' !== $error_description ) {
					$message .= '<p>' . esc_html( $error_description ) . '</p>';
				}
		}

		$message .= '<p><a class="button" href="' . esc_url( wp_login_url() ) . '">' . esc_html__( 'Back to login', 'poolgate-sso-for-amazon-cognito' ) . '</a></p>';

		wp_die( wp_kses_post( $message ), esc_html__( 'Login error', 'poolgate-sso-for-amazon-cognito' ), array( 'response' => 400 ) );
	}

	/**
	 * Handles the redirect back from Cognito.
	 *
	 * @param string $code  Authorization code.
	 * @param string $state State returned by Cognito.
	 */
	public function handle_callback( $code, $state ) {
		$cookie_state = isset( $_COOKIE[ self::STATE_COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::STATE_COOKIE ] ) ) : '';
		$stored       = $state ? get_transient( 'ssoac_state_' . $state ) : false;

		if ( ! $stored || '' === $cookie_state || ! hash_equals( $cookie_state, $state ) ) {
			$this->fail( __( 'The login request expired or is invalid. Please try again.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		delete_transient( 'ssoac_state_' . $state );
		setcookie( self::STATE_COOKIE, '', time() - YEAR_IN_SECONDS, COOKIEPATH ? COOKIEPATH : '/', COOKIE_DOMAIN );

		$tokens = $this->client->exchange_code_for_tokens( $code, self::get_callback_url(), $stored['verifier'] );
		if ( is_wp_error( $tokens ) ) {
			$this->fail( __( 'Could not get tokens from Amazon Cognito. Check the plugin settings.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		$claims = $this->client->validate_id_token( $tokens['id_token'] );
		if ( is_wp_error( $claims ) ) {
			$this->fail( $claims->get_error_message() );
		}

		$user_info = $this->client->get_user_info( $tokens['access_token'] );
		if ( is_wp_error( $user_info ) ) {
			$this->fail( __( 'Could not read the user’s attributes. Make sure the "openid" and "email" scopes are enabled.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		if ( isset( $user_info['sub'], $claims['sub'] ) && $user_info['sub'] !== $claims['sub'] ) {
			$this->fail( __( 'The user information does not match the ID token.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		// userInfo first; the ID token adds what userInfo lacks (cognito:groups).
		$data = array_merge( $claims, $user_info );

		$email = isset( $data['email'] ) ? sanitize_email( $data['email'] ) : '';
		if ( ! is_email( $email ) ) {
			$this->fail( __( 'Amazon Cognito did not return an email address. Make sure the "email" scope is enabled.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		$verified = isset( $data['email_verified'] ) && in_array( $data['email_verified'], array( true, 'true', 1, '1' ), true );

		/**
		 * Whether only verified Cognito email addresses may log in.
		 *
		 * Turning this off lets anyone who can sign up to the user pool with an
		 * unverified address log in as the WordPress user with that address.
		 *
		 * @param bool $require Default true.
		 */
		if ( ! $verified && apply_filters( 'ssoac_require_verified_email', true ) ) {
			$this->fail( __( 'Your email address is not verified in Amazon Cognito.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		$groups = isset( $data['cognito:groups'] ) ? array_map( 'strval', (array) $data['cognito:groups'] ) : array();

		$user = $this->get_or_create_user( $data, $email, $groups );
		if ( is_wp_error( $user ) ) {
			$this->fail( $user->get_error_message() );
		}

		$this->save_user_metadata( $user->ID, $data, $groups );

		/**
		 * Fires after a user has logged in through Amazon Cognito, before the auth cookie is set.
		 *
		 * @param WP_User $user   The user.
		 * @param array   $data   Merged ID token claims and userInfo attributes.
		 * @param array   $groups Cognito groups.
		 */
		do_action( 'ssoac_user_authenticated', $user, $data, $groups );

		/**
		 * Filters the user before they are logged in. Return a WP_Error to block the login.
		 *
		 * Lets security plugins or site code apply their own rules to Cognito logins.
		 *
		 * @param WP_User|WP_Error $user   The user.
		 * @param array            $data   Merged ID token claims and userInfo attributes.
		 * @param array            $groups Cognito groups.
		 */
		$user = apply_filters( 'ssoac_authenticate', $user, $data, $groups );
		if ( ! $user instanceof WP_User ) {
			$this->fail( is_wp_error( $user ) ? $user->get_error_message() : __( 'Login blocked.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		wp_set_current_user( $user->ID );
		wp_set_auth_cookie( $user->ID, true );
		do_action( 'wp_login', $user->user_login, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.

		$redirect_to = $stored['redirect_to'] ? $stored['redirect_to'] : admin_url();
		/** This filter is documented in wp-login.php */
		$redirect_to = apply_filters( 'login_redirect', $redirect_to, $stored['redirect_to'], $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.

		wp_safe_redirect( $redirect_to ? $redirect_to : admin_url() );
		exit;
	}

	/**
	 * Stops with an error message and a link back to the login page.
	 *
	 * @param string $message Plain-text message.
	 */
	private function fail( $message ) {
		ssoac_log( 'Login failed: ' . $message );
		wp_die(
			'<p>' . esc_html( $message ) . '</p><p><a class="button" href="' . esc_url( wp_login_url() ) . '">' . esc_html__( 'Back to login', 'poolgate-sso-for-amazon-cognito' ) . '</a></p>',
			esc_html__( 'Login error', 'poolgate-sso-for-amazon-cognito' ),
			array( 'response' => 403 )
		);
	}

	/**
	 * Finds the WordPress user (by Cognito sub, then by email) or creates one.
	 *
	 * @param array  $data   Cognito attributes.
	 * @param string $email  Verified email.
	 * @param array  $groups Cognito groups.
	 * @return WP_User|WP_Error
	 */
	private function get_or_create_user( $data, $email, $groups ) {
		$user = false;

		if ( ! empty( $data['sub'] ) ) {
			$found = get_users(
				array(
					'meta_key'   => 'ssoac_sub', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
					'meta_value' => sanitize_text_field( $data['sub'] ), // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value
					'number'     => 1,
				)
			);
			$user  = $found ? $found[0] : false;
		}

		if ( ! $user ) {
			$user = get_user_by( 'email', $email );
		}

		if ( $user ) {
			$this->update_user_profile( $user->ID, $data );
			$this->role_manager->assign_roles_from_groups( $user->ID, $groups );
			return $user;
		}

		/**
		 * Whether a WordPress account is created for Cognito users who don't have one.
		 *
		 * Off by default: a site administrator must enable "Create accounts" in
		 * the settings. New accounts never get a privileged role.
		 *
		 * @param bool  $create Default: the "Create accounts" setting.
		 * @param array $data   Cognito attributes.
		 */
		if ( ! apply_filters( 'ssoac_allow_user_creation', (bool) get_option( 'ssoac_allow_user_creation', '0' ), $data ) ) {
			return new WP_Error( 'ssoac_no_account', __( 'There is no WordPress account for this user. Ask the site administrator for access.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		$username = $this->generate_username( $email, $data );
		$userdata = array_filter(
			array(
				'user_login'   => $username,
				'user_email'   => $email,
				'user_pass'    => wp_generate_password( 32, true, true ),
				'first_name'   => $this->get_field( $data, array( 'given_name' ) ),
				'last_name'    => $this->get_field( $data, array( 'family_name' ) ),
				'display_name' => $this->get_field( $data, array( 'name', 'given_name' ), $username ),
				'user_url'     => esc_url_raw( $this->get_field( $data, array( 'website' ) ) ),
			),
			static function ( $value ) {
				return '' !== $value;
			}
		);
		// No role yet: the role manager assigns it from the Cognito groups.
		$userdata['role'] = '';

		$user_id = wp_insert_user( $userdata );
		if ( is_wp_error( $user_id ) ) {
			return $user_id;
		}

		$this->role_manager->assign_roles_from_groups( $user_id, $groups );

		return get_user_by( 'id', $user_id );
	}

	/**
	 * Updates name and URL of an existing user from Cognito attributes.
	 *
	 * @param int   $user_id User ID.
	 * @param array $data    Cognito attributes.
	 */
	private function update_user_profile( $user_id, $data ) {
		$fields = array(
			'first_name'   => $this->get_field( $data, array( 'given_name' ) ),
			'last_name'    => $this->get_field( $data, array( 'family_name' ) ),
			'display_name' => $this->get_field( $data, array( 'name' ) ),
			'user_url'     => esc_url_raw( $this->get_field( $data, array( 'website' ) ) ),
		);

		$fields = array_filter( $fields );
		if ( $fields ) {
			$fields['ID'] = $user_id;
			wp_update_user( $fields );
		}
	}

	/**
	 * Stores Cognito attributes as user meta with the ssoac_ prefix.
	 *
	 * @param int   $user_id User ID.
	 * @param array $data    Cognito attributes.
	 * @param array $groups  Cognito groups.
	 */
	private function save_user_metadata( $user_id, $data, $groups ) {
		$skip = array( 'aud', 'auth_time', 'exp', 'iat', 'iss', 'jti', 'token_use', 'at_hash', 'origin_jti', 'event_id', 'nonce', 'cognito:groups', 'identities' );

		foreach ( $data as $key => $value ) {
			if ( in_array( $key, $skip, true ) || '' === $value || null === $value || array() === $value ) {
				continue;
			}

			$meta_key = 'ssoac_' . sanitize_key( str_replace( ':', '_', $key ) );

			if ( is_bool( $value ) ) {
				$value = $value ? '1' : '0';
			} elseif ( is_array( $value ) ) {
				$value = map_deep( $value, 'sanitize_text_field' );
			} else {
				$value = sanitize_text_field( (string) $value );
			}

			update_user_meta( $user_id, $meta_key, $value );
		}

		update_user_meta( $user_id, 'ssoac_authenticated', '1' );
		update_user_meta( $user_id, 'ssoac_groups', $groups );
		update_user_meta( $user_id, 'ssoac_last_sync', current_time( 'mysql', true ) );
	}

	/**
	 * Returns the first non-empty attribute among $keys.
	 *
	 * @param array  $data    Attributes.
	 * @param array  $keys    Candidate keys.
	 * @param string $default Fallback.
	 * @return string
	 */
	private function get_field( $data, $keys, $default = '' ) {
		foreach ( $keys as $key ) {
			if ( ! empty( $data[ $key ] ) && is_scalar( $data[ $key ] ) ) {
				return sanitize_text_field( (string) $data[ $key ] );
			}
		}
		return $default;
	}

	/**
	 * Builds a unique username from the email (or the Cognito username).
	 *
	 * @param string $email Email.
	 * @param array  $data  Cognito attributes.
	 * @return string
	 */
	private function generate_username( $email, $data ) {
		$base = sanitize_user( strstr( $email, '@', true ), true );

		if ( '' === $base && ! empty( $data['preferred_username'] ) ) {
			$base = sanitize_user( (string) $data['preferred_username'], true );
		}
		if ( '' === $base ) {
			$base = 'cognito_user';
		}

		$username = $base;
		$i        = 1;
		while ( username_exists( $username ) ) {
			$username = $base . $i;
			++$i;
		}

		return $username;
	}
}
