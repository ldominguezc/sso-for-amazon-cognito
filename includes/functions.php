<?php
/**
 * Helper functions.
 *
 * @package SSO_For_Amazon_Cognito
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Writes a message to the PHP error log, only when WP_DEBUG is on.
 *
 * Never pass tokens, secrets or personal data to this function.
 *
 * @param string $message Message to log.
 */
function ssoac_log( $message ) {
	if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
		error_log( 'SSO for Amazon Cognito: ' . $message ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
	}
}

/**
 * Returns a login-page text option, falling back to its default when empty.
 *
 * @param string $option  Option name.
 * @param string $default Default (already translated) text.
 * @return string
 */
function ssoac_get_text_option( $option, $default ) {
	$value = get_option( $option, '' );
	return ( is_string( $value ) && '' !== trim( $value ) ) ? $value : $default;
}

/**
 * Whether the Cognito-only login screen is active.
 *
 * Define SSOAC_SHOW_WP_LOGIN as true in wp-config.php to bring back the
 * WordPress login form if Cognito is unavailable.
 *
 * @return bool
 */
function ssoac_hide_wp_login() {
	if ( defined( 'SSOAC_SHOW_WP_LOGIN' ) && SSOAC_SHOW_WP_LOGIN ) {
		return false;
	}
	return (bool) get_option( 'ssoac_auth_enabled' ) && (bool) get_option( 'ssoac_hide_wp_login' );
}
