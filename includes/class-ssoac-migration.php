<?php
/**
 * Migrates settings and user data from the pre-2.0 "Cognito Authentication" plugin.
 *
 * @package Poolgate_SSO_For_Amazon_Cognito
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * One-time migration from the old "cognito_" prefix to "ssoac_".
 *
 * Old data is copied, not deleted, so the previous plugin keeps working if
 * it is reactivated.
 */
class SSOAC_Migration {

	const DB_VERSION = '2';

	/**
	 * Option names used by versions 1.x of the plugin (without prefix).
	 *
	 * @var string[]
	 */
	private static $legacy_options = array(
		'auth_enabled',
		'region',
		'user_pool_id',
		'client_id',
		'client_secret',
		'domain',
		'scopes',
		'default_role',
		'auto_create_roles',
		'hide_wp_login',
		'login_title',
		'button_text',
		'button_description',
		'alternative_text',
		'created_roles',
	);

	/**
	 * Runs the migration once.
	 */
	public static function maybe_migrate() {
		if ( get_option( 'ssoac_db_version' ) === self::DB_VERSION ) {
			return;
		}

		foreach ( self::$legacy_options as $name ) {
			$old = get_option( 'cognito_' . $name, null );
			if ( null !== $old && null === get_option( 'ssoac_' . $name, null ) ) {
				update_option( 'ssoac_' . $name, $old );
			}
		}

		self::copy_user_meta();

		update_option( 'ssoac_db_version', self::DB_VERSION );
	}

	/**
	 * Copies user meta written by 1.x (cognito_*) to the new ssoac_* keys.
	 */
	private static function copy_user_meta() {
		global $wpdb;

		$legacy_keys = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->prepare(
				"SELECT DISTINCT meta_key FROM {$wpdb->usermeta} WHERE meta_key LIKE %s",
				$wpdb->esc_like( 'cognito_' ) . '%'
			)
		);

		foreach ( $legacy_keys as $old_key ) {
			$new_key = 'ssoac_' . substr( $old_key, strlen( 'cognito_' ) );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->query(
				$wpdb->prepare(
					"INSERT INTO {$wpdb->usermeta} (user_id, meta_key, meta_value)
					SELECT old.user_id, %s, old.meta_value FROM {$wpdb->usermeta} old
					WHERE old.meta_key = %s
					AND NOT EXISTS (
						SELECT 1 FROM (SELECT user_id, meta_key FROM {$wpdb->usermeta}) cur
						WHERE cur.user_id = old.user_id AND cur.meta_key = %s
					)",
					$new_key,
					$old_key,
					$new_key
				)
			);
		}

		if ( $legacy_keys ) {
			$user_ids = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$wpdb->prepare(
					"SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE meta_key LIKE %s",
					$wpdb->esc_like( 'ssoac_' ) . '%'
				)
			);
			foreach ( $user_ids as $user_id ) {
				wp_cache_delete( (int) $user_id, 'user_meta' );
			}
		}
	}
}
