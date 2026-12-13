<?php
/**
 * Maps Cognito groups to WordPress roles.
 *
 * @package SSO_For_Amazon_Cognito
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Assigns, creates and deletes roles based on Cognito groups.
 */
class SSOAC_Role_Manager {

	/**
	 * Core roles that the plugin never deletes.
	 *
	 * @var string[]
	 */
	const CORE_ROLES = array( 'administrator', 'editor', 'author', 'contributor', 'subscriber' );

	/**
	 * Replaces the user's roles with the ones matching their Cognito groups.
	 *
	 * Each group becomes the role with the same (normalized) slug. Missing roles
	 * are created, with the capabilities of Subscriber, when automatic role
	 * creation is enabled. Users without a matching group get the default role.
	 *
	 * @param int      $user_id User ID.
	 * @param string[] $groups  Cognito groups.
	 * @return bool Whether at least one role came from a group.
	 */
	public function assign_roles_from_groups( $user_id, $groups ) {
		/**
		 * Filters whether the plugin should manage this user's roles.
		 *
		 * Return false to leave the roles of an existing user untouched.
		 *
		 * @param bool     $manage  Default true.
		 * @param int      $user_id User ID.
		 * @param string[] $groups  Cognito groups.
		 */
		if ( ! apply_filters( 'ssoac_manage_user_roles', true, $user_id, $groups ) ) {
			return false;
		}

		$roles = array();
		foreach ( (array) $groups as $group ) {
			$slug = $this->normalize_role_name( $group );
			if ( '' === $slug ) {
				continue;
			}
			if ( ! $this->role_exists( $slug ) ) {
				if ( ! get_option( 'ssoac_auto_create_roles', true ) || ! $this->create_role( $slug, $group ) ) {
					continue;
				}
			}
			$roles[] = $slug;
		}

		$from_groups = ! empty( $roles );
		if ( ! $from_groups ) {
			$default = get_option( 'ssoac_default_role', 'subscriber' );
			$roles   = array( $this->role_exists( $default ) ? $default : 'subscriber' );
		}

		/**
		 * Filters the roles given to a user who logs in through Cognito.
		 *
		 * @param string[] $roles   Role slugs.
		 * @param int      $user_id User ID.
		 * @param string[] $groups  Cognito groups.
		 */
		$roles = (array) apply_filters( 'ssoac_user_roles', array_unique( $roles ), $user_id, $groups );

		$user = new WP_User( $user_id );
		$user->set_role( '' );
		foreach ( $roles as $role ) {
			$user->add_role( $role );
		}

		ssoac_log( sprintf( 'User %d now has roles: %s', $user_id, implode( ', ', $roles ) ) );

		return $from_groups;
	}

	/**
	 * Turns a group name into a role slug ("Premium Users" → "premium_users").
	 *
	 * @param string $group_name Group name.
	 * @return string
	 */
	public function normalize_role_name( $group_name ) {
		$slug = strtolower( (string) $group_name );
		$slug = preg_replace( '/[^a-z0-9_\-]/', '_', $slug );
		$slug = preg_replace( '/_+/', '_', $slug );
		return trim( $slug, '_' );
	}

	/**
	 * Whether the role exists.
	 *
	 * @param string $role_slug Role slug.
	 * @return bool
	 */
	private function role_exists( $role_slug ) {
		return null !== get_role( $role_slug );
	}

	/**
	 * Creates a role with Subscriber capabilities and remembers it.
	 *
	 * @param string $role_slug    Role slug.
	 * @param string $display_name Cognito group name.
	 * @return bool
	 */
	private function create_role( $role_slug, $display_name ) {
		$subscriber   = get_role( 'subscriber' );
		$capabilities = $subscriber ? $subscriber->capabilities : array( 'read' => true );

		if ( ! add_role( $role_slug, $display_name, $capabilities ) ) {
			return false;
		}

		$created   = $this->get_created_roles();
		$created[] = array(
			'slug'          => $role_slug,
			'name'          => $display_name,
			'created_at'    => current_time( 'mysql' ),
			'cognito_group' => $display_name,
		);
		update_option( 'ssoac_created_roles', $created, false );

		ssoac_log( 'Created role ' . $role_slug );
		return true;
	}

	/**
	 * Roles created by the plugin.
	 *
	 * @return array[]
	 */
	public function get_created_roles() {
		$roles = get_option( 'ssoac_created_roles', array() );
		return is_array( $roles ) ? $roles : array();
	}

	/**
	 * Deletes a role the plugin created. Core roles are never deleted.
	 *
	 * @param string $role_slug Role slug.
	 * @return bool
	 */
	public function delete_role( $role_slug ) {
		$created = $this->get_created_roles();
		$slugs   = wp_list_pluck( $created, 'slug' );

		if ( in_array( $role_slug, self::CORE_ROLES, true ) || ! in_array( $role_slug, $slugs, true ) ) {
			return false;
		}

		remove_role( $role_slug );

		$created = array_values(
			array_filter(
				$created,
				static function ( $role ) use ( $role_slug ) {
					return $role['slug'] !== $role_slug;
				}
			)
		);
		update_option( 'ssoac_created_roles', $created, false );

		return true;
	}

	/**
	 * Cognito groups seen on users who logged in with Cognito.
	 *
	 * @return string[]
	 */
	public function get_detected_groups() {
		$user_ids = get_users(
			array(
				'meta_key'   => 'ssoac_authenticated', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
				'meta_value' => '1', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value
				'fields'     => 'ID',
				'number'     => 500,
			)
		);

		$groups = array();
		foreach ( $user_ids as $user_id ) {
			$user_groups = get_user_meta( $user_id, 'ssoac_groups', true );
			if ( is_array( $user_groups ) ) {
				$groups = array_merge( $groups, $user_groups );
			}
		}

		return array_values( array_unique( $groups ) );
	}

	/**
	 * Number of users who have logged in with Cognito.
	 *
	 * @return int
	 */
	public function count_cognito_users() {
		$query = new WP_User_Query(
			array(
				'meta_key'    => 'ssoac_authenticated', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
				'meta_value'  => '1', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value
				'fields'      => 'ID',
				'number'      => 1,
				'count_total' => true,
			)
		);
		return (int) $query->get_total();
	}
}
