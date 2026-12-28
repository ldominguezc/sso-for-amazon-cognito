<?php
/**
 * Main plugin class: wires hooks for the login page, callback and logout.
 *
 * @package Poolgate_SSO_For_Amazon_Cognito
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Plugin bootstrap.
 */
class SSOAC_Plugin {

	/**
	 * Singleton instance.
	 *
	 * @var SSOAC_Plugin|null
	 */
	private static $instance = null;

	/**
	 * Returns the instance.
	 *
	 * @return SSOAC_Plugin
	 */
	public static function get_instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Registers hooks.
	 */
	private function __construct() {
		SSOAC_Migration::maybe_migrate();

		add_action( 'init', array( $this, 'route_request' ) );
		add_filter( 'query_vars', array( $this, 'add_query_vars' ) );
		add_action( 'template_redirect', array( $this, 'handle_logout_page' ) );

		add_action( 'login_form', array( $this, 'render_login_button' ) );
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_login_styles' ) );
		add_filter( 'login_message', array( $this, 'render_cognito_only_login' ) );
		add_action( 'login_form_logout', array( $this, 'intercept_logout' ), 1 );
		add_filter( 'allow_password_reset', array( $this, 'block_password_reset' ), 10, 2 );

		add_filter( 'plugin_action_links_' . plugin_basename( SSOAC_PLUGIN_FILE ), array( $this, 'add_settings_link' ) );

		SSOAC_Settings::init();
	}

	/**
	 * Disables password resets for accounts this plugin created.
	 *
	 * Those accounts have a random password nobody knows and log in only
	 * through Amazon Cognito, so a reset would add a second way in that
	 * skips Cognito (for example after the user was disabled there).
	 *
	 * @param bool $allow   Whether the reset is allowed.
	 * @param int  $user_id User ID.
	 * @return bool
	 */
	public function block_password_reset( $allow, $user_id ) {
		if ( ! $allow || '1' !== get_user_meta( $user_id, 'ssoac_created', true ) ) {
			return $allow;
		}

		/**
		 * Whether accounts created by Poolgate may reset their WordPress password.
		 *
		 * @param bool $allow   Default false.
		 * @param int  $user_id User ID.
		 */
		return (bool) apply_filters( 'ssoac_allow_password_reset', false, $user_id );
	}

	/**
	 * Activation: sets default options.
	 */
	public static function activate() {
		SSOAC_Migration::maybe_migrate();
		add_option( 'ssoac_auth_enabled', '0' );
		add_option( 'ssoac_scopes', 'openid email' );
		add_option( 'ssoac_auto_create_roles', '1' );
		add_option( 'ssoac_hide_wp_login', '0' );
		add_option( 'ssoac_default_role', 'subscriber' );
		add_option( 'ssoac_allow_user_creation', '0' );
		add_option( 'ssoac_allowed_privileged_roles', array() );
	}

	/**
	 * Adds the logout query var.
	 *
	 * @param string[] $vars Query vars.
	 * @return string[]
	 */
	public function add_query_vars( $vars ) {
		$vars[] = 'ssoac_logout';
		return $vars;
	}

	/**
	 * Adds a Settings link on the Plugins screen.
	 *
	 * @param string[] $links Action links.
	 * @return string[]
	 */
	public function add_settings_link( $links ) {
		$url = admin_url( 'options-general.php?page=' . SSOAC_Settings::PAGE );
		array_unshift( $links, '<a href="' . esc_url( $url ) . '">' . esc_html__( 'Settings', 'poolgate-sso-for-amazon-cognito' ) . '</a>' );
		return $links;
	}

	/**
	 * Starts the login or handles the callback (?ssoac=login|callback).
	 *
	 * The login request is checked with a nonce. The callback is a redirect
	 * from Amazon Cognito, which cannot carry a WordPress nonce: it is
	 * protected by the OAuth 2.0 state (random, single use, bound to a cookie
	 * set when the login started) and by PKCE.
	 */
	public function route_request() {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		if ( ! isset( $_GET['ssoac'] ) ) {
			return;
		}

		$action  = sanitize_key( wp_unslash( $_GET['ssoac'] ) );
		$handler = new SSOAC_Auth_Handler();

		if ( 'login' === $action ) {
			// The login link on wp-login.php carries a nonce, so other sites cannot start the flow.
			$nonce = isset( $_GET['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_GET['_wpnonce'] ) ) : '';
			if ( ! wp_verify_nonce( $nonce, 'ssoac_login' ) ) {
				wp_die(
					'<p>' . esc_html__( 'The login link has expired. Please try again.', 'poolgate-sso-for-amazon-cognito' ) . '</p><p><a class="button" href="' . esc_url( wp_login_url() ) . '">' . esc_html__( 'Back to login', 'poolgate-sso-for-amazon-cognito' ) . '</a></p>',
					esc_html__( 'Login error', 'poolgate-sso-for-amazon-cognito' ),
					array( 'response' => 403 )
				);
			}
			$redirect_to = isset( $_GET['redirect_to'] ) ? esc_url_raw( wp_unslash( $_GET['redirect_to'] ) ) : '';
			$handler->initiate_login( $redirect_to );
		} elseif ( 'callback' === $action ) {
			if ( isset( $_GET['error'] ) ) {
				$handler->handle_error(
					sanitize_key( wp_unslash( $_GET['error'] ) ),
					isset( $_GET['error_description'] ) ? sanitize_text_field( wp_unslash( $_GET['error_description'] ) ) : ''
				);
			} elseif ( isset( $_GET['code'] ) ) {
				$handler->handle_callback(
					sanitize_text_field( wp_unslash( $_GET['code'] ) ),
					isset( $_GET['state'] ) ? sanitize_text_field( wp_unslash( $_GET['state'] ) ) : ''
				);
			}
		}
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
	}

	/**
	 * Login URL, keeping redirect_to from the login page.
	 *
	 * @return string
	 */
	private function get_login_url() {
		$redirect_to = isset( $_REQUEST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		return SSOAC_Auth_Handler::get_login_url( $redirect_to );
	}

	/**
	 * Adds the "Continue with Cognito" button under the WordPress login form.
	 */
	public function render_login_button() {
		if ( ! get_option( 'ssoac_auth_enabled' ) || ssoac_hide_wp_login() ) {
			return;
		}
		?>
		<div class="ssoac-login-wrap">
			<p class="ssoac-or"><?php echo esc_html( ssoac_get_text_option( 'ssoac_alternative_text', __( 'Or', 'poolgate-sso-for-amazon-cognito' ) ) ); ?></p>
			<a href="<?php echo esc_url( $this->get_login_url() ); ?>" class="button button-secondary button-large ssoac-login-button">
				<?php echo esc_html( ssoac_get_text_option( 'ssoac_button_text', __( 'Continue with Cognito', 'poolgate-sso-for-amazon-cognito' ) ) ); ?>
			</a>
		</div>
		<?php
	}

	/**
	 * Loads the login page styles.
	 */
	public function enqueue_login_styles() {
		if ( ! get_option( 'ssoac_auth_enabled' ) ) {
			return;
		}
		wp_enqueue_style( 'ssoac-login', SSOAC_PLUGIN_URL . 'assets/css/login.css', array( 'login' ), SSOAC_VERSION );
		if ( ssoac_hide_wp_login() ) {
			wp_enqueue_style( 'ssoac-login-only', SSOAC_PLUGIN_URL . 'assets/css/login-cognito-only.css', array( 'ssoac-login' ), SSOAC_VERSION );
		}
	}

	/**
	 * When the WordPress form is hidden, shows the Cognito box instead.
	 *
	 * @param string $message Login message.
	 * @return string
	 */
	public function render_cognito_only_login( $message ) {
		// Only on the main login screen, not on register or lost password.
		if ( ! ssoac_hide_wp_login() || isset( $_GET['action'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			return $message;
		}

		ob_start();
		?>
		<div class="ssoac-login-container">
			<h2 class="ssoac-login-title"><?php echo esc_html( ssoac_get_text_option( 'ssoac_login_title', __( 'Log in', 'poolgate-sso-for-amazon-cognito' ) ) ); ?></h2>
			<a href="<?php echo esc_url( $this->get_login_url() ); ?>" class="button button-primary button-large ssoac-login-button">
				<?php echo esc_html( ssoac_get_text_option( 'ssoac_button_text', __( 'Continue with Cognito', 'poolgate-sso-for-amazon-cognito' ) ) ); ?>
			</a>
			<p class="ssoac-login-description"><?php echo esc_html( ssoac_get_text_option( 'ssoac_button_description', '' ) ); ?></p>
		</div>
		<?php
		return ob_get_clean();
	}

	/**
	 * Logs Cognito users out of the Hosted UI too.
	 *
	 * Runs on wp-login.php?action=logout before WordPress handles it.
	 */
	public function intercept_logout() {
		check_admin_referer( 'log-out' );

		$user_id = get_current_user_id();
		if ( ! $user_id || ! get_user_meta( $user_id, 'ssoac_authenticated', true ) ) {
			return;
		}

		$client = new SSOAC_Client();
		if ( ! get_option( 'ssoac_auth_enabled' ) || ! $client->is_configured() ) {
			return;
		}

		wp_logout();

		$logout_id = wp_generate_password( 20, false );
		set_transient( 'ssoac_logout_' . $logout_id, home_url( '/' ), 5 * MINUTE_IN_SECONDS );

		wp_safe_redirect( add_query_arg( 'ssoac_logout', $logout_id, home_url( '/' ) ) );
		exit;
	}

	/**
	 * Shows an interstitial page that signs the user out of Cognito, then returns home.
	 */
	public function handle_logout_page() {
		$logout_id = sanitize_text_field( (string) get_query_var( 'ssoac_logout' ) );
		if ( '' === $logout_id ) {
			return;
		}

		$return_url = get_transient( 'ssoac_logout_' . $logout_id );
		if ( ! $return_url ) {
			wp_safe_redirect( home_url( '/' ) );
			exit;
		}
		delete_transient( 'ssoac_logout_' . $logout_id );

		$client     = new SSOAC_Client();
		$logout_url = $client->get_logout_url( $return_url );

		nocache_headers();
		$this->render_logout_page( $logout_url, $return_url );
		exit;
	}

	/**
	 * Renders the logout interstitial.
	 *
	 * Cognito only redirects back if the return URL is listed as an allowed
	 * sign-out URL; the script falls back to a hidden iframe and then to the
	 * home page so the user is never stuck on a Cognito error page.
	 *
	 * @param string $logout_url Cognito logout URL.
	 * @param string $return_url Home URL.
	 */
	private function render_logout_page( $logout_url, $return_url ) {
		$data = array(
			'logoutUrl' => $logout_url,
			'returnUrl' => $return_url,
		);
		?>
<!DOCTYPE html>
<html <?php language_attributes(); ?>>
<head>
	<meta charset="<?php bloginfo( 'charset' ); ?>">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<meta name="robots" content="noindex, nofollow">
	<title><?php echo esc_html( sprintf( /* translators: %s: site name */ __( 'Logging out – %s', 'poolgate-sso-for-amazon-cognito' ), get_bloginfo( 'name' ) ) ); ?></title>
	<?php
	wp_register_style( 'ssoac-logout', SSOAC_PLUGIN_URL . 'assets/css/logout.css', array(), SSOAC_VERSION );
	wp_print_styles( 'ssoac-logout' );
	?>
</head>
<body>
	<div class="ssoac-logout">
		<div class="ssoac-spinner" aria-hidden="true"></div>
		<h1><?php esc_html_e( 'Logging out', 'poolgate-sso-for-amazon-cognito' ); ?></h1>
		<p><?php esc_html_e( 'One moment please, we are closing your session.', 'poolgate-sso-for-amazon-cognito' ); ?></p>
		<p><a href="<?php echo esc_url( $return_url ); ?>"><?php esc_html_e( 'Continue', 'poolgate-sso-for-amazon-cognito' ); ?></a></p>
	</div>
	<?php
	wp_register_script( 'ssoac-logout', SSOAC_PLUGIN_URL . 'assets/js/logout.js', array(), SSOAC_VERSION, true );
	wp_add_inline_script( 'ssoac-logout', 'window.ssoacLogout = ' . wp_json_encode( $data ) . ';', 'before' );
	wp_print_scripts( 'ssoac-logout' );
	?>
</body>
</html>
		<?php
	}
}
