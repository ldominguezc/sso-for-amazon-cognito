<?php
/**
 * Removes the plugin's options and user meta when it is deleted.
 *
 * Roles created from Cognito groups are kept, so users don't lose them.
 *
 * @package Poolgate_SSO_For_Amazon_Cognito
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;

$ssoac_options = array(
	'ssoac_auth_enabled',
	'ssoac_region',
	'ssoac_user_pool_id',
	'ssoac_client_id',
	'ssoac_client_secret',
	'ssoac_domain',
	'ssoac_scopes',
	'ssoac_default_role',
	'ssoac_auto_create_roles',
	'ssoac_hide_wp_login',
	'ssoac_login_title',
	'ssoac_button_text',
	'ssoac_button_description',
	'ssoac_alternative_text',
	'ssoac_created_roles',
	'ssoac_db_version',
	'ssoac_allow_user_creation',
	'ssoac_allowed_privileged_roles',
);

foreach ( $ssoac_options as $ssoac_option ) {
	delete_option( $ssoac_option );
}

delete_metadata( 'user', 0, 'ssoac_authenticated', '', true );

// phpcs:ignore WordPress.DB.DirectDatabaseQuery
$wpdb->query(
	$wpdb->prepare(
		"DELETE FROM {$wpdb->usermeta} WHERE meta_key LIKE %s",
		$wpdb->esc_like( 'ssoac_' ) . '%'
	)
);
