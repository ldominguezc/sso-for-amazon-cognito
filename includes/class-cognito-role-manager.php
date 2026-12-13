<?php
if (!defined('ABSPATH')) exit;

class Cognito_Role_Manager {

    /**
     * Assign user roles based on Cognito groups.
     * If the role does not exist, it is created automatically.
     */
    public function assign_roles_from_groups($user_id, $cognito_groups) {
        $user = new WP_User($user_id);

        // Remove existing roles
        foreach ($user->roles as $role) {
            $user->remove_role($role);
        }

        // Assign roles based on Cognito groups
        $assigned = false;

        if (!empty($cognito_groups) && is_array($cognito_groups)) {
            foreach ($cognito_groups as $group) {
                // Standardize the group name for use as a role
                $role_slug = $this->normalize_role_name($group);

                // Check if the role exists in WordPress
                if (!$this->role_exists($role_slug)) {
                    // Create the role if automatic creation is enabled
                    if (get_option('cognito_auto_create_roles', true)) {
                        $this->create_role($role_slug, $group);
                    } else {
                        // If roles cannot be created automatically, continue to the next step.
                        continue;
                    }
                }

                // Assign the role to the user
                $user->add_role($role_slug);
                $assigned = true;

                // Log for debugging
                error_log("Cognito Auth: Asignado rol '{$role_slug}' (grupo Cognito: '{$group}') al usuario ID: {$user_id}");
            }
        }

        // If no role was assigned, assign the default role.
        if (!$assigned) {
            $default_role = get_option('cognito_default_role', 'subscriber');
            $user->add_role($default_role);
            error_log("Cognito Auth: Asignado rol por defecto '{$default_role}' al usuario ID: {$user_id}");
        }

        return $assigned;
    }

    /**
     * Normalize the Cognito group name for use as a roleplay slug
     */
    private function normalize_role_name($group_name) {
        // Convert to lowercase
        $slug = strtolower($group_name);

        // Replace spaces and special characters with underscores
        $slug = preg_replace('/[^a-z0-9_\-]/', '_', $slug);

        // Remove multiple underscores
        $slug = preg_replace('/_+/', '_', $slug);

        // Remove underscores at the beginning and end
        $slug = trim($slug, '_');

        return $slug;
    }

    /**
     * Check if a role exists in WordPress
     */
    private function role_exists($role_slug) {
        $roles = wp_roles();
        return isset($roles->roles[$role_slug]);
    }

    /**
     * Create a new role in WordPress
     */
    private function create_role($role_slug, $display_name) {
        // Obtain base capacities (we use subscriber's as a base)
        $subscriber = get_role('subscriber');
        $capabilities = $subscriber ? $subscriber->capabilities : array('read' => true);

        // Create the role
        $result = add_role(
            $role_slug,
            $display_name,
            $capabilities
        );

        if ($result) {
            error_log("Cognito Auth: Rol creado: '{$role_slug}' (nombre: '{$display_name}')");

            // Save information about the created role
            $created_roles = get_option('cognito_created_roles', array());
            if (!in_array($role_slug, $created_roles)) {
                $created_roles[] = array(
                    'slug' => $role_slug,
                    'name' => $display_name,
                    'created_at' => current_time('mysql'),
                    'cognito_group' => $display_name
                );
                update_option('cognito_created_roles', $created_roles);
            }

            return true;
        }

        error_log("Cognito Auth: Error al crear el rol '{$role_slug}'");
        return false;
    }

    /**
     * Get all the roles created by Cognito
     */
    public function get_created_roles() {
        return get_option('cognito_created_roles', array());
    }

    /**
     * Remove a role created by this plugin
     */
    public function delete_role($role_slug) {
        // Verify that the role is not one of the default WordPress roles
        $default_roles = array('administrator', 'editor', 'author', 'contributor', 'subscriber');
        if (in_array($role_slug, $default_roles)) {
            return false;
        }
        // Remove the role
        remove_role($role_slug);
        // Update the list of created roles
        $created_roles = get_option('cognito_created_roles', array());
        $created_roles = array_filter($created_roles, function($role) use ($role_slug) {
            return $role['slug'] !== $role_slug;
        });
        update_option('cognito_created_roles', array_values($created_roles));

        error_log("Cognito Auth: Rol eliminado: '{$role_slug}'");
        return true;
    }

    /**
     * Obtiene todos los grupos de Cognito detectados
     */
    public function get_detected_groups() {
        global $wpdb;
        $groups = array();
        $users = get_users(array(
            'meta_key' => 'cognito_authenticated',
            'meta_value' => true
        ));
        foreach ($users as $user) {
            $cognito_groups = get_user_meta($user->ID, 'cognito_groups', true);
            if (!empty($cognito_groups) && is_array($cognito_groups)) {
                $groups = array_merge($groups, $cognito_groups);
            }
        }

        return array_unique($groups);
    }
}