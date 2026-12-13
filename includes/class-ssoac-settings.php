<?php
/**
 * Settings page (Settings → Amazon Cognito SSO).
 *
 * @package SSO_For_Amazon_Cognito
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Registers and renders the plugin settings.
 */
class SSOAC_Settings {

	const PAGE  = 'sso-for-amazon-cognito';
	const GROUP = 'ssoac_settings';

	/**
	 * Hooks.
	 */
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'add_menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'register' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue' ) );
		add_action( 'wp_ajax_ssoac_delete_role', array( __CLASS__, 'ajax_delete_role' ) );
	}

	/**
	 * Adds the page under Settings.
	 */
	public static function add_menu() {
		add_options_page(
			__( 'SSO for Amazon Cognito', 'sso-for-amazon-cognito' ),
			__( 'Amazon Cognito SSO', 'sso-for-amazon-cognito' ),
			'manage_options',
			self::PAGE,
			array( __CLASS__, 'render_page' )
		);
	}

	/**
	 * Registers each option with its sanitizer.
	 */
	public static function register() {
		$text     = array(
			'type'              => 'string',
			'sanitize_callback' => 'sanitize_text_field',
			'default'           => '',
		);
		$checkbox = array(
			'type'              => 'string',
			'sanitize_callback' => array( __CLASS__, 'sanitize_checkbox' ),
			'default'           => '0',
		);

		register_setting( self::GROUP, 'ssoac_auth_enabled', $checkbox );
		register_setting( self::GROUP, 'ssoac_hide_wp_login', $checkbox );
		register_setting( self::GROUP, 'ssoac_auto_create_roles', array_merge( $checkbox, array( 'default' => '1' ) ) );
		register_setting(
			self::GROUP,
			'ssoac_region',
			array(
				'type'              => 'string',
				'sanitize_callback' => array( __CLASS__, 'sanitize_region' ),
				'default'           => '',
			)
		);
		register_setting( self::GROUP, 'ssoac_user_pool_id', $text );
		register_setting( self::GROUP, 'ssoac_client_id', $text );
		register_setting(
			self::GROUP,
			'ssoac_client_secret',
			array(
				'type'              => 'string',
				'sanitize_callback' => array( __CLASS__, 'sanitize_secret' ),
				'default'           => '',
			)
		);
		register_setting(
			self::GROUP,
			'ssoac_domain',
			array(
				'type'              => 'string',
				'sanitize_callback' => array( __CLASS__, 'sanitize_domain' ),
				'default'           => '',
			)
		);
		register_setting(
			self::GROUP,
			'ssoac_scopes',
			array(
				'type'              => 'string',
				'sanitize_callback' => array( __CLASS__, 'sanitize_scopes' ),
				'default'           => 'openid email',
			)
		);
		register_setting(
			self::GROUP,
			'ssoac_default_role',
			array(
				'type'              => 'string',
				'sanitize_callback' => array( __CLASS__, 'sanitize_role' ),
				'default'           => 'subscriber',
			)
		);
		register_setting( self::GROUP, 'ssoac_login_title', $text );
		register_setting( self::GROUP, 'ssoac_button_text', $text );
		register_setting( self::GROUP, 'ssoac_button_description', $text );
		register_setting( self::GROUP, 'ssoac_alternative_text', $text );
	}

	/**
	 * Checkbox → '1' or '0'.
	 *
	 * @param mixed $value Raw value.
	 * @return string
	 */
	public static function sanitize_checkbox( $value ) {
		return empty( $value ) ? '0' : '1';
	}

	/**
	 * AWS region such as us-east-1.
	 *
	 * @param mixed $value Raw value.
	 * @return string
	 */
	public static function sanitize_region( $value ) {
		$value = strtolower( trim( (string) $value ) );
		return preg_match( '/^[a-z]{2}(-[a-z]+)+-\d$/', $value ) ? $value : '';
	}

	/**
	 * Keeps the stored secret when the field is submitted empty.
	 *
	 * @param mixed $value Raw value.
	 * @return string
	 */
	public static function sanitize_secret( $value ) {
		$value = trim( sanitize_text_field( (string) $value ) );
		return '' === $value ? (string) get_option( 'ssoac_client_secret', '' ) : $value;
	}

	/**
	 * Hosted UI domain: https URL without path or trailing slash.
	 *
	 * @param mixed $value Raw value.
	 * @return string
	 */
	public static function sanitize_domain( $value ) {
		$value = trim( (string) $value );
		if ( '' === $value ) {
			return '';
		}
		if ( ! preg_match( '#^https?://#i', $value ) ) {
			$value = 'https://' . $value;
		}
		$host = wp_parse_url( $value, PHP_URL_HOST );
		if ( ! $host ) {
			add_settings_error( 'ssoac_domain', 'ssoac_domain', __( 'The Cognito domain is not a valid URL.', 'sso-for-amazon-cognito' ) );
			return (string) get_option( 'ssoac_domain', '' );
		}
		return 'https://' . strtolower( $host );
	}

	/**
	 * Space-separated OAuth scopes.
	 *
	 * @param mixed $value Raw value.
	 * @return string
	 */
	public static function sanitize_scopes( $value ) {
		$scopes = preg_split( '/[\s,]+/', (string) $value, -1, PREG_SPLIT_NO_EMPTY );
		$scopes = array_filter(
			$scopes,
			static function ( $scope ) {
				return (bool) preg_match( '#^[A-Za-z0-9._:/\-]+$#', $scope );
			}
		);
		if ( ! in_array( 'openid', $scopes, true ) ) {
			array_unshift( $scopes, 'openid' );
		}
		return implode( ' ', array_unique( $scopes ) );
	}

	/**
	 * An existing role slug.
	 *
	 * @param mixed $value Raw value.
	 * @return string
	 */
	public static function sanitize_role( $value ) {
		$value = sanitize_key( (string) $value );
		return get_role( $value ) ? $value : 'subscriber';
	}

	/**
	 * Loads the settings page script.
	 *
	 * @param string $hook Current admin page.
	 */
	public static function enqueue( $hook ) {
		if ( 'settings_page_' . self::PAGE !== $hook ) {
			return;
		}

		wp_enqueue_script( 'ssoac-admin', SSOAC_PLUGIN_URL . 'assets/js/admin.js', array( 'jquery' ), SSOAC_VERSION, true );
		wp_localize_script(
			'ssoac-admin',
			'ssoacAdmin',
			array(
				'nonce'         => wp_create_nonce( 'ssoac_delete_role' ),
				'confirmHide'   => __( "Hide the WordPress login form?\n\nOnly do this after you have tested logging in with Cognito. If Cognito fails, add define( 'SSOAC_SHOW_WP_LOGIN', true ); to wp-config.php to get the form back.", 'sso-for-amazon-cognito' ),
				'confirmDelete' => __( 'Delete this role? Users who have it will lose it.', 'sso-for-amazon-cognito' ),
				'deleting'      => __( 'Deleting…', 'sso-for-amazon-cognito' ),
				'delete'        => __( 'Delete', 'sso-for-amazon-cognito' ),
				'error'         => __( 'The role could not be deleted.', 'sso-for-amazon-cognito' ),
			)
		);
	}

	/**
	 * AJAX: deletes a role created by the plugin.
	 */
	public static function ajax_delete_role() {
		check_ajax_referer( 'ssoac_delete_role', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( __( 'You are not allowed to do this.', 'sso-for-amazon-cognito' ), 403 );
		}

		$role_slug = isset( $_POST['role_slug'] ) ? sanitize_key( wp_unslash( $_POST['role_slug'] ) ) : '';
		$manager   = new SSOAC_Role_Manager();

		if ( '' === $role_slug || ! $manager->delete_role( $role_slug ) ) {
			wp_send_json_error( __( 'The role could not be deleted.', 'sso-for-amazon-cognito' ) );
		}

		wp_send_json_success();
	}

	/**
	 * Prints a text input row.
	 *
	 * @param string $name        Option name.
	 * @param string $label       Label.
	 * @param string $description Help text.
	 * @param array  $attrs       Extra attributes (type, placeholder, required).
	 */
	private static function text_row( $name, $label, $description = '', $attrs = array() ) {
		$attrs = wp_parse_args(
			$attrs,
			array(
				'type'        => 'text',
				'placeholder' => '',
				'value'       => (string) get_option( $name, '' ),
			)
		);
		?>
		<tr>
			<th scope="row"><label for="<?php echo esc_attr( $name ); ?>"><?php echo esc_html( $label ); ?></label></th>
			<td>
				<input type="<?php echo esc_attr( $attrs['type'] ); ?>"
					name="<?php echo esc_attr( $name ); ?>"
					id="<?php echo esc_attr( $name ); ?>"
					value="<?php echo esc_attr( $attrs['value'] ); ?>"
					placeholder="<?php echo esc_attr( $attrs['placeholder'] ); ?>"
					class="regular-text"
					autocomplete="off" />
				<?php if ( $description ) : ?>
					<p class="description"><?php echo esc_html( $description ); ?></p>
				<?php endif; ?>
			</td>
		</tr>
		<?php
	}

	/**
	 * Prints a checkbox row.
	 *
	 * @param string $name        Option name.
	 * @param string $label       Label.
	 * @param string $description Help text.
	 * @param string $default     Default value.
	 */
	private static function checkbox_row( $name, $label, $description, $default = '0' ) {
		?>
		<tr>
			<th scope="row"><?php echo esc_html( $label ); ?></th>
			<td>
				<input type="hidden" name="<?php echo esc_attr( $name ); ?>" value="0" />
				<label>
					<input type="checkbox" name="<?php echo esc_attr( $name ); ?>" id="<?php echo esc_attr( $name ); ?>" value="1" <?php checked( '1', (string) get_option( $name, $default ) ); ?> />
					<?php echo esc_html( $description ); ?>
				</label>
			</td>
		</tr>
		<?php
	}

	/**
	 * Prints a status row.
	 *
	 * @param string $label Label.
	 * @param bool   $ok    Whether the item is OK.
	 */
	private static function status_row( $label, $ok ) {
		?>
		<tr>
			<td><?php echo esc_html( $label ); ?></td>
			<td>
				<?php if ( $ok ) : ?>
					<span class="dashicons dashicons-yes-alt" style="color:#008a20" aria-hidden="true"></span> <?php esc_html_e( 'Yes', 'sso-for-amazon-cognito' ); ?>
				<?php else : ?>
					<span class="dashicons dashicons-dismiss" style="color:#d63638" aria-hidden="true"></span> <?php esc_html_e( 'No', 'sso-for-amazon-cognito' ); ?>
				<?php endif; ?>
			</td>
		</tr>
		<?php
	}

	/**
	 * Renders the settings page.
	 */
	public static function render_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$roles_manager   = new SSOAC_Role_Manager();
		$detected_groups = $roles_manager->get_detected_groups();
		$created_roles   = $roles_manager->get_created_roles();
		$has_secret      = '' !== (string) get_option( 'ssoac_client_secret', '' );
		?>
		<div class="wrap">
			<h1><?php echo esc_html( get_admin_page_title() ); ?></h1>

			<?php if ( defined( 'SSOAC_SHOW_WP_LOGIN' ) && SSOAC_SHOW_WP_LOGIN ) : ?>
				<div class="notice notice-warning inline"><p><?php esc_html_e( 'SSOAC_SHOW_WP_LOGIN is defined in wp-config.php, so the WordPress login form is always shown.', 'sso-for-amazon-cognito' ); ?></p></div>
			<?php endif; ?>

			<form action="options.php" method="post">
				<?php settings_fields( self::GROUP ); ?>

				<h2><?php esc_html_e( 'Amazon Cognito', 'sso-for-amazon-cognito' ); ?></h2>
				<table class="form-table" role="presentation">
					<?php
					self::checkbox_row( 'ssoac_auth_enabled', __( 'Enable', 'sso-for-amazon-cognito' ), __( 'Show the Cognito login button on the WordPress login page', 'sso-for-amazon-cognito' ) );
					self::text_row(
						'ssoac_domain',
						__( 'Cognito domain', 'sso-for-amazon-cognito' ),
						__( 'Your user pool’s Hosted UI domain, e.g. https://your-domain.auth.us-east-1.amazoncognito.com', 'sso-for-amazon-cognito' ),
						array(
							'type'        => 'url',
							'placeholder' => 'https://your-domain.auth.us-east-1.amazoncognito.com',
						)
					);
					self::text_row( 'ssoac_client_id', __( 'App client ID', 'sso-for-amazon-cognito' ) );
					self::text_row(
						'ssoac_client_secret',
						__( 'App client secret', 'sso-for-amazon-cognito' ),
						$has_secret
							? __( 'A secret is saved. Leave empty to keep it.', 'sso-for-amazon-cognito' )
							: __( 'Leave empty if your app client has no secret.', 'sso-for-amazon-cognito' ),
						array(
							'type'  => 'password',
							'value' => '',
						)
					);
					self::text_row( 'ssoac_region', __( 'AWS region', 'sso-for-amazon-cognito' ), __( 'For example us-east-1 or eu-west-1.', 'sso-for-amazon-cognito' ), array( 'placeholder' => 'us-east-1' ) );
					self::text_row( 'ssoac_user_pool_id', __( 'User pool ID', 'sso-for-amazon-cognito' ), __( 'Recommended. When set, the plugin checks that the ID token was issued by this user pool.', 'sso-for-amazon-cognito' ), array( 'placeholder' => 'us-east-1_XXXXXXXXX' ) );
					self::text_row( 'ssoac_scopes', __( 'OAuth scopes', 'sso-for-amazon-cognito' ), __( 'Separated by spaces. They must be enabled in the app client. Usually "openid email profile".', 'sso-for-amazon-cognito' ), array( 'placeholder' => 'openid email' ) );
					?>
				</table>

				<h2><?php esc_html_e( 'Login page', 'sso-for-amazon-cognito' ); ?></h2>
				<table class="form-table" role="presentation">
					<?php
					self::checkbox_row( 'ssoac_hide_wp_login', __( 'Cognito only', 'sso-for-amazon-cognito' ), __( 'Hide the WordPress username and password form', 'sso-for-amazon-cognito' ) );
					self::text_row( 'ssoac_button_text', __( 'Button text', 'sso-for-amazon-cognito' ), '', array( 'placeholder' => __( 'Continue with Cognito', 'sso-for-amazon-cognito' ) ) );
					self::text_row( 'ssoac_alternative_text', __( 'Separator text', 'sso-for-amazon-cognito' ), __( 'Shown above the button when both login methods are available.', 'sso-for-amazon-cognito' ), array( 'placeholder' => __( 'Or', 'sso-for-amazon-cognito' ) ) );
					self::text_row( 'ssoac_login_title', __( 'Title', 'sso-for-amazon-cognito' ), __( 'Shown when the WordPress form is hidden.', 'sso-for-amazon-cognito' ), array( 'placeholder' => __( 'Log in', 'sso-for-amazon-cognito' ) ) );
					self::text_row( 'ssoac_button_description', __( 'Text under the button', 'sso-for-amazon-cognito' ), __( 'Shown when the WordPress form is hidden.', 'sso-for-amazon-cognito' ) );
					?>
				</table>

				<h2><?php esc_html_e( 'Roles', 'sso-for-amazon-cognito' ); ?></h2>
				<p><?php esc_html_e( 'On every login the user’s roles are replaced by the WordPress roles whose slug matches their Cognito groups (for example "Premium Users" → premium_users). Users with no matching group get the default role.', 'sso-for-amazon-cognito' ); ?></p>
				<table class="form-table" role="presentation">
					<?php self::checkbox_row( 'ssoac_auto_create_roles', __( 'Create roles', 'sso-for-amazon-cognito' ), __( 'Create a role (with Subscriber capabilities) for each Cognito group that has none', 'sso-for-amazon-cognito' ), '1' ); ?>
					<tr>
						<th scope="row"><label for="ssoac_default_role"><?php esc_html_e( 'Default role', 'sso-for-amazon-cognito' ); ?></label></th>
						<td>
							<select name="ssoac_default_role" id="ssoac_default_role">
								<?php wp_dropdown_roles( get_option( 'ssoac_default_role', 'subscriber' ) ); ?>
							</select>
						</td>
					</tr>
				</table>

				<?php submit_button(); ?>
			</form>

			<h2><?php esc_html_e( 'App client settings in AWS', 'sso-for-amazon-cognito' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Allowed callback URL', 'sso-for-amazon-cognito' ); ?></th>
					<td><code><?php echo esc_html( SSOAC_Auth_Handler::get_callback_url() ); ?></code></td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Allowed sign-out URL', 'sso-for-amazon-cognito' ); ?></th>
					<td><code><?php echo esc_html( home_url( '/' ) ); ?></code></td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'OAuth grant type', 'sso-for-amazon-cognito' ); ?></th>
					<td><?php esc_html_e( 'Authorization code grant', 'sso-for-amazon-cognito' ); ?></td>
				</tr>
			</table>

			<?php if ( $detected_groups ) : ?>
				<h2><?php esc_html_e( 'Cognito groups seen so far', 'sso-for-amazon-cognito' ); ?></h2>
				<p>
					<?php foreach ( $detected_groups as $group ) : ?>
						<code><?php echo esc_html( $group ); ?></code>
					<?php endforeach; ?>
				</p>
			<?php endif; ?>

			<?php if ( $created_roles ) : ?>
				<h2><?php esc_html_e( 'Roles created by the plugin', 'sso-for-amazon-cognito' ); ?></h2>
				<table class="widefat striped" style="max-width:900px">
					<thead>
						<tr>
							<th><?php esc_html_e( 'Role', 'sso-for-amazon-cognito' ); ?></th>
							<th><?php esc_html_e( 'Cognito group', 'sso-for-amazon-cognito' ); ?></th>
							<th><?php esc_html_e( 'Created', 'sso-for-amazon-cognito' ); ?></th>
							<th><span class="screen-reader-text"><?php esc_html_e( 'Actions', 'sso-for-amazon-cognito' ); ?></span></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $created_roles as $role ) : ?>
							<tr>
								<td><code><?php echo esc_html( $role['slug'] ); ?></code></td>
								<td><?php echo esc_html( $role['cognito_group'] ); ?></td>
								<td><?php echo esc_html( $role['created_at'] ); ?></td>
								<td><button type="button" class="button button-link-delete ssoac-delete-role" data-role="<?php echo esc_attr( $role['slug'] ); ?>"><?php esc_html_e( 'Delete', 'sso-for-amazon-cognito' ); ?></button></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>

			<h2><?php esc_html_e( 'Status', 'sso-for-amazon-cognito' ); ?></h2>
			<table class="widefat striped" style="max-width:600px">
				<tbody>
					<?php
					self::status_row( __( 'Cognito login enabled', 'sso-for-amazon-cognito' ), (bool) get_option( 'ssoac_auth_enabled' ) );
					self::status_row( __( 'Domain set', 'sso-for-amazon-cognito' ), '' !== (string) get_option( 'ssoac_domain', '' ) );
					self::status_row( __( 'Client ID set', 'sso-for-amazon-cognito' ), '' !== (string) get_option( 'ssoac_client_id', '' ) );
					self::status_row( __( 'Client secret set', 'sso-for-amazon-cognito' ), $has_secret );
					self::status_row( __( 'User pool ID set (issuer check)', 'sso-for-amazon-cognito' ), '' !== (string) get_option( 'ssoac_user_pool_id', '' ) );
					self::status_row( __( 'WordPress login form hidden', 'sso-for-amazon-cognito' ), ssoac_hide_wp_login() );
					?>
					<tr>
						<td><?php esc_html_e( 'Users who logged in with Cognito', 'sso-for-amazon-cognito' ); ?></td>
						<td><?php echo esc_html( number_format_i18n( $roles_manager->count_cognito_users() ) ); ?></td>
					</tr>
				</tbody>
			</table>

			<?php if ( ssoac_hide_wp_login() ) : ?>
				<div class="notice notice-warning inline" style="margin-top:20px">
					<p><strong><?php esc_html_e( 'Emergency access', 'sso-for-amazon-cognito' ); ?></strong></p>
					<p>
						<?php
						printf(
							/* translators: %s: PHP code to add to wp-config.php */
							esc_html__( 'If Cognito stops working, add %s to wp-config.php to show the WordPress login form again.', 'sso-for-amazon-cognito' ),
							"<code>define( 'SSOAC_SHOW_WP_LOGIN', true );</code>"
						);
						?>
					</p>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}
}
