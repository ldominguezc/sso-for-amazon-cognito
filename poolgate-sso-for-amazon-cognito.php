<?php
/**
 * Plugin Name:       Poolgate – SSO for Amazon Cognito
 * Plugin URI:        https://github.com/ldominguezc/sso-for-amazon-cognito
 * Description:       Log in to WordPress with the Amazon Cognito Hosted UI (OAuth 2.0 / OpenID Connect) and assign WordPress roles from Cognito groups.
 * Version:           2.1.0
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            Luis Domínguez
 * Author URI:        https://github.com/ldominguezc
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       poolgate-sso-for-amazon-cognito
 *
 * @package Poolgate_SSO_For_Amazon_Cognito
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'SSOAC_VERSION', '2.1.0' );
define( 'SSOAC_PLUGIN_FILE', __FILE__ );
define( 'SSOAC_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'SSOAC_PLUGIN_URL', plugin_dir_url( __FILE__ ) );

require_once SSOAC_PLUGIN_DIR . 'includes/functions.php';
require_once SSOAC_PLUGIN_DIR . 'includes/class-ssoac-migration.php';
require_once SSOAC_PLUGIN_DIR . 'includes/class-ssoac-client.php';
require_once SSOAC_PLUGIN_DIR . 'includes/class-ssoac-role-manager.php';
require_once SSOAC_PLUGIN_DIR . 'includes/class-ssoac-auth-handler.php';
require_once SSOAC_PLUGIN_DIR . 'includes/class-ssoac-settings.php';
require_once SSOAC_PLUGIN_DIR . 'includes/class-ssoac-plugin.php';

register_activation_hook( __FILE__, array( 'SSOAC_Plugin', 'activate' ) );

add_action( 'plugins_loaded', array( 'SSOAC_Plugin', 'get_instance' ) );
