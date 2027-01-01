<?php
/**
 * Settings page (Settings → Poolgate SSO).
 *
 * @package Poolgate_SSO_For_Amazon_Cognito
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Registers and renders the plugin settings.
 */
class SSOAC_Settings {

	const PAGE  = 'poolgate-sso-for-amazon-cognito';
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
			__( 'Poolgate – SSO for Amazon Cognito', 'poolgate-sso-for-amazon-cognito' ),
			__( 'Poolgate SSO', 'poolgate-sso-for-amazon-cognito' ),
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
		register_setting( self::GROUP, 'ssoac_allow_user_creation', $checkbox );
		register_setting(
			self::GROUP,
			'ssoac_allowed_privileged_roles',
			array(
				'type'              => 'array',
				'sanitize_callback' => array( __CLASS__, 'sanitize_privileged_roles' ),
				'default'           => array(),
			)
		);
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
	 * Hosted UI domain: https://<hostname>, no path, query or trailing slash.
	 *
	 * Accepts Cognito domains (xxx.auth.<region>.amazoncognito.com) and custom
	 * domains. The hostname must be a valid DNS name: letters, digits and
	 * hyphens in dot-separated labels, at least two labels.
	 *
	 * @param mixed $value Raw value.
	 * @return string
	 */
	public static function sanitize_domain( $value ) {
		$value = trim( sanitize_text_field( (string) $value ) );
		if ( '' === $value ) {
			return '';
		}
		if ( ! preg_match( '#^[a-z][a-z0-9+.\-]*://#i', $value ) ) {
			$value = 'https://' . $value;
		}

		$url    = esc_url_raw( $value, array( 'https' ) );
		$host   = $url ? strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) ) : '';
		$label  = '[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?';
		$is_dns = (bool) preg_match( '/^' . $label . '(?:\.' . $label . ')+$/', $host ) && strlen( $host ) <= 253;

		if ( ! $is_dns || filter_var( $host, FILTER_VALIDATE_IP ) ) {
			add_settings_error( 'ssoac_domain', 'ssoac_domain', __( 'The Cognito domain must be an https address such as https://your-domain.auth.us-east-1.amazoncognito.com.', 'poolgate-sso-for-amazon-cognito' ) );
			return (string) get_option( 'ssoac_domain', '' );
		}

		return 'https://' . $host;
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
		$value   = sanitize_key( (string) $value );
		$manager = new SSOAC_Role_Manager();
		return get_role( $value ) && ! $manager->is_privileged_role( $value ) ? $value : 'subscriber';
	}

	/**
	 * Privileged roles a site administrator allows Cognito groups to grant.
	 *
	 * @param mixed $value Raw value.
	 * @return string[]
	 */
	public static function sanitize_privileged_roles( $value ) {
		$manager = new SSOAC_Role_Manager();
		$roles   = array_map( 'sanitize_key', array_filter( (array) $value, 'is_string' ) );
		return array_values(
			array_filter(
				array_unique( $roles ),
				static function ( $role ) use ( $manager ) {
					return $manager->is_privileged_role( $role );
				}
			)
		);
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
				'confirmHide'   => __( "Hide the WordPress login form?\n\nOnly do this after you have tested logging in with Cognito. If Cognito fails, add define( 'SSOAC_SHOW_WP_LOGIN', true ); to wp-config.php to get the form back.", 'poolgate-sso-for-amazon-cognito' ),
				'confirmDelete' => __( 'Delete this role? Users who have it will lose it.', 'poolgate-sso-for-amazon-cognito' ),
				'deleting'      => __( 'Deleting…', 'poolgate-sso-for-amazon-cognito' ),
				'delete'        => __( 'Delete', 'poolgate-sso-for-amazon-cognito' ),
				'error'         => __( 'The role could not be deleted.', 'poolgate-sso-for-amazon-cognito' ),
			)
		);
	}

	/**
	 * AJAX: deletes a role created by the plugin.
	 */
	public static function ajax_delete_role() {
		check_ajax_referer( 'ssoac_delete_role', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( __( 'You are not allowed to do this.', 'poolgate-sso-for-amazon-cognito' ), 403 );
		}

		$role_slug = isset( $_POST['role_slug'] ) ? sanitize_key( wp_unslash( $_POST['role_slug'] ) ) : '';
		$manager   = new SSOAC_Role_Manager();

		if ( '' === $role_slug || ! $manager->delete_role( $role_slug ) ) {
			wp_send_json_error( __( 'The role could not be deleted.', 'poolgate-sso-for-amazon-cognito' ) );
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
					<span class="dashicons dashicons-yes-alt" style="color:#008a20" aria-hidden="true"></span> <?php esc_html_e( 'Yes', 'poolgate-sso-for-amazon-cognito' ); ?>
				<?php else : ?>
					<span class="dashicons dashicons-dismiss" style="color:#d63638" aria-hidden="true"></span> <?php esc_html_e( 'No', 'poolgate-sso-for-amazon-cognito' ); ?>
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
				<div class="notice notice-warning inline"><p><?php esc_html_e( 'SSOAC_SHOW_WP_LOGIN is defined in wp-config.php, so the WordPress login form is always shown.', 'poolgate-sso-for-amazon-cognito' ); ?></p></div>
			<?php endif; ?>

			<form action="options.php" method="post">
				<?php settings_fields( self::GROUP ); ?>

				<h2><?php esc_html_e( 'Amazon Cognito', 'poolgate-sso-for-amazon-cognito' ); ?></h2>
				<table class="form-table" role="presentation">
					<?php
					self::checkbox_row( 'ssoac_auth_enabled', __( 'Enable', 'poolgate-sso-for-amazon-cognito' ), __( 'Show the Cognito login button on the WordPress login page', 'poolgate-sso-for-amazon-cognito' ) );
					self::text_row(
						'ssoac_domain',
						__( 'Cognito domain', 'poolgate-sso-for-amazon-cognito' ),
						__( 'Your user pool’s Hosted UI domain, e.g. https://your-domain.auth.us-east-1.amazoncognito.com', 'poolgate-sso-for-amazon-cognito' ),
						array(
							'type'        => 'url',
							'placeholder' => 'https://your-domain.auth.us-east-1.amazoncognito.com',
						)
					);
					self::text_row( 'ssoac_client_id', __( 'App client ID', 'poolgate-sso-for-amazon-cognito' ) );
					self::text_row(
						'ssoac_client_secret',
						__( 'App client secret', 'poolgate-sso-for-amazon-cognito' ),
						$has_secret
							? __( 'A secret is saved. Leave empty to keep it.', 'poolgate-sso-for-amazon-cognito' )
							: __( 'Leave empty if your app client has no secret.', 'poolgate-sso-for-amazon-cognito' ),
						array(
							'type'  => 'password',
							'value' => '',
						)
					);
					self::text_row( 'ssoac_region', __( 'AWS region', 'poolgate-sso-for-amazon-cognito' ), __( 'For example us-east-1 or eu-west-1.', 'poolgate-sso-for-amazon-cognito' ), array( 'placeholder' => 'us-east-1' ) );
					self::text_row( 'ssoac_user_pool_id', __( 'User pool ID', 'poolgate-sso-for-amazon-cognito' ), __( 'Recommended. When set, the plugin checks that the ID token was issued by this user pool.', 'poolgate-sso-for-amazon-cognito' ), array( 'placeholder' => 'us-east-1_XXXXXXXXX' ) );
					self::text_row( 'ssoac_scopes', __( 'OAuth scopes', 'poolgate-sso-for-amazon-cognito' ), __( 'Separated by spaces. They must be enabled in the app client. Usually "openid email profile".', 'poolgate-sso-for-amazon-cognito' ), array( 'placeholder' => 'openid email' ) );
					?>
				</table>

				<h2><?php esc_html_e( 'Login page', 'poolgate-sso-for-amazon-cognito' ); ?></h2>
				<table class="form-table" role="presentation">
					<?php
					self::checkbox_row( 'ssoac_hide_wp_login', __( 'Cognito only', 'poolgate-sso-for-amazon-cognito' ), __( 'Hide the WordPress username and password form', 'poolgate-sso-for-amazon-cognito' ) );
					self::text_row( 'ssoac_button_text', __( 'Button text', 'poolgate-sso-for-amazon-cognito' ), '', array( 'placeholder' => __( 'Continue with Cognito', 'poolgate-sso-for-amazon-cognito' ) ) );
					self::text_row( 'ssoac_alternative_text', __( 'Separator text', 'poolgate-sso-for-amazon-cognito' ), __( 'Shown above the button when both login methods are available.', 'poolgate-sso-for-amazon-cognito' ), array( 'placeholder' => __( 'Or', 'poolgate-sso-for-amazon-cognito' ) ) );
					self::text_row( 'ssoac_login_title', __( 'Title', 'poolgate-sso-for-amazon-cognito' ), __( 'Shown when the WordPress form is hidden.', 'poolgate-sso-for-amazon-cognito' ), array( 'placeholder' => __( 'Log in', 'poolgate-sso-for-amazon-cognito' ) ) );
					self::text_row( 'ssoac_button_description', __( 'Text under the button', 'poolgate-sso-for-amazon-cognito' ), __( 'Shown when the WordPress form is hidden.', 'poolgate-sso-for-amazon-cognito' ) );
					?>
				</table>

				<h2><?php esc_html_e( 'Users and roles', 'poolgate-sso-for-amazon-cognito' ); ?></h2>
				<p><?php esc_html_e( 'On every login the user’s roles are synced with the WordPress roles whose slug matches their Cognito groups (for example "Premium Users" → premium_users). Users with no matching group get the default role.', 'poolgate-sso-for-amazon-cognito' ); ?></p>
				<p><?php esc_html_e( 'Privileged roles (any role that can do more than read, such as Administrator, Editor, Author, Contributor or roles from other plugins like Shop manager) are never given from a Cognito group, and are never removed from a user who already has them, unless you allow that role below.', 'poolgate-sso-for-amazon-cognito' ); ?></p>
				<table class="form-table" role="presentation">
					<?php
					self::checkbox_row( 'ssoac_allow_user_creation', __( 'Create accounts', 'poolgate-sso-for-amazon-cognito' ), __( 'Create a WordPress account the first time a Cognito user without one logs in. New accounts only get roles that can do no more than read. When off, only existing WordPress users (matched by verified email) can log in.', 'poolgate-sso-for-amazon-cognito' ) );
					self::checkbox_row( 'ssoac_auto_create_roles', __( 'Create roles', 'poolgate-sso-for-amazon-cognito' ), __( 'Create a role (with Subscriber capabilities) for each Cognito group that has none', 'poolgate-sso-for-amazon-cognito' ), '1' );
					?>
					<tr>
						<th scope="row"><label for="ssoac_default_role"><?php esc_html_e( 'Default role', 'poolgate-sso-for-amazon-cognito' ); ?></label></th>
						<td>
							<select name="ssoac_default_role" id="ssoac_default_role">
								<?php
								$default_role = (string) get_option( 'ssoac_default_role', 'subscriber' );
								foreach ( wp_roles()->get_names() as $slug => $name ) {
									if ( $roles_manager->is_privileged_role( $slug ) ) {
										continue;
									}
									printf( '<option value="%1$s" %2$s>%3$s</option>', esc_attr( $slug ), selected( $default_role, $slug, false ), esc_html( translate_user_role( $name ) ) );
								}
								?>
							</select>
						</td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Privileged roles from groups', 'poolgate-sso-for-amazon-cognito' ); ?></th>
						<td>
							<fieldset>
								<legend class="screen-reader-text"><?php esc_html_e( 'Privileged roles from groups', 'poolgate-sso-for-amazon-cognito' ); ?></legend>
								<input type="hidden" name="ssoac_allowed_privileged_roles[]" value="" />
								<?php
								$allowed = $roles_manager->get_allowed_privileged_roles();
								foreach ( wp_roles()->get_names() as $slug => $name ) {
									if ( ! $roles_manager->is_privileged_role( $slug ) ) {
										continue;
									}
									?>
									<label>
										<input type="checkbox" name="ssoac_allowed_privileged_roles[]" value="<?php echo esc_attr( $slug ); ?>" <?php checked( in_array( $slug, $allowed, true ) ); ?> />
										<?php echo esc_html( translate_user_role( $name ) ); ?> <code><?php echo esc_html( $slug ); ?></code>
									</label><br />
									<?php
								}
								?>
								<p class="description"><?php esc_html_e( 'Only for accounts created in WordPress, never for accounts this plugin created. Only tick a role if you fully control who can join the Cognito group with that name.', 'poolgate-sso-for-amazon-cognito' ); ?></p>
							</fieldset>
						</td>
					</tr>
				</table>

				<?php submit_button(); ?>
			</form>

			<h2><?php esc_html_e( 'App client settings in AWS', 'poolgate-sso-for-amazon-cognito' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Allowed callback URL', 'poolgate-sso-for-amazon-cognito' ); ?></th>
					<td><code><?php echo esc_html( SSOAC_Auth_Handler::get_callback_url() ); ?></code></td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Allowed sign-out URL', 'poolgate-sso-for-amazon-cognito' ); ?></th>
					<td><code><?php echo esc_html( home_url( '/' ) ); ?></code></td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'OAuth grant type', 'poolgate-sso-for-amazon-cognito' ); ?></th>
					<td><?php esc_html_e( 'Authorization code grant', 'poolgate-sso-for-amazon-cognito' ); ?></td>
				</tr>
			</table>

			<?php if ( $detected_groups ) : ?>
				<h2><?php esc_html_e( 'Cognito groups seen so far', 'poolgate-sso-for-amazon-cognito' ); ?></h2>
				<p>
					<?php foreach ( $detected_groups as $group ) : ?>
						<code><?php echo esc_html( $group ); ?></code>
					<?php endforeach; ?>
				</p>
			<?php endif; ?>

			<?php if ( $created_roles ) : ?>
				<h2><?php esc_html_e( 'Roles created by the plugin', 'poolgate-sso-for-amazon-cognito' ); ?></h2>
				<table class="widefat striped" style="max-width:900px">
					<thead>
						<tr>
							<th><?php esc_html_e( 'Role', 'poolgate-sso-for-amazon-cognito' ); ?></th>
							<th><?php esc_html_e( 'Cognito group', 'poolgate-sso-for-amazon-cognito' ); ?></th>
							<th><?php esc_html_e( 'Created', 'poolgate-sso-for-amazon-cognito' ); ?></th>
							<th><span class="screen-reader-text"><?php esc_html_e( 'Actions', 'poolgate-sso-for-amazon-cognito' ); ?></span></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $created_roles as $role ) : ?>
							<tr>
								<td><code><?php echo esc_html( $role['slug'] ); ?></code></td>
								<td><?php echo esc_html( $role['cognito_group'] ); ?></td>
								<td><?php echo esc_html( $role['created_at'] ); ?></td>
								<td><button type="button" class="button button-link-delete ssoac-delete-role" data-role="<?php echo esc_attr( $role['slug'] ); ?>"><?php esc_html_e( 'Delete', 'poolgate-sso-for-amazon-cognito' ); ?></button></td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php endif; ?>

			<h2><?php esc_html_e( 'Status', 'poolgate-sso-for-amazon-cognito' ); ?></h2>
			<table class="widefat striped" style="max-width:600px">
				<tbody>
					<?php
					self::status_row( __( 'Cognito login enabled', 'poolgate-sso-for-amazon-cognito' ), (bool) get_option( 'ssoac_auth_enabled' ) );
					self::status_row( __( 'Domain set', 'poolgate-sso-for-amazon-cognito' ), '' !== (string) get_option( 'ssoac_domain', '' ) );
					self::status_row( __( 'Client ID set', 'poolgate-sso-for-amazon-cognito' ), '' !== (string) get_option( 'ssoac_client_id', '' ) );
					self::status_row( __( 'Client secret set', 'poolgate-sso-for-amazon-cognito' ), $has_secret );
					self::status_row( __( 'User pool ID set (issuer check)', 'poolgate-sso-for-amazon-cognito' ), '' !== (string) get_option( 'ssoac_user_pool_id', '' ) );
					self::status_row( __( 'WordPress login form hidden', 'poolgate-sso-for-amazon-cognito' ), ssoac_hide_wp_login() );
					?>
					<tr>
						<td><?php esc_html_e( 'Users who logged in with Cognito', 'poolgate-sso-for-amazon-cognito' ); ?></td>
						<td><?php echo esc_html( number_format_i18n( $roles_manager->count_cognito_users() ) ); ?></td>
					</tr>
				</tbody>
			</table>

			<?php if ( ssoac_hide_wp_login() ) : ?>
				<div class="notice notice-warning inline" style="margin-top:20px">
					<p><strong><?php esc_html_e( 'Emergency access', 'poolgate-sso-for-amazon-cognito' ); ?></strong></p>
					<p>
						<?php
						printf(
							/* translators: %s: PHP code to add to wp-config.php */
							esc_html__( 'If Cognito stops working, add %s to wp-config.php to show the WordPress login form again.', 'poolgate-sso-for-amazon-cognito' ),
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
