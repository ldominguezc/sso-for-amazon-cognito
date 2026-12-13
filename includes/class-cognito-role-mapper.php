<?php
if (!defined('ABSPATH')) exit;

class Cognito_Role_Mapper {

    public function assign_role($user_id, $cognito_groups) {
        $role_mapping = $this->get_role_mapping();

        $user = new WP_User($user_id);

        // Remove existing roles
        foreach ($user->roles as $role) {
            $user->remove_role($role);
        }

        // Assign new role based on Cognito groups
        $assigned = false;

        if (!empty($cognito_groups) && is_array($cognito_groups)) {
            foreach ($cognito_groups as $group) {
                if (isset($role_mapping[$group])) {
                    $user->add_role($role_mapping[$group]);
                    $assigned = true;
                    break; // Assign only the first matching role
                }
            }
        }

        // If there is no match, assign the default role.
        if (!$assigned) {
            $default_role = get_option('cognito_default_role', 'subscriber');
            $user->add_role($default_role);
        }
    }

    private function get_role_mapping() {
        $mapping_option = get_option('cognito_role_mapping', array());
        $mapping = array();

        //Convert the configuration array to an associative array
        if (!empty($mapping_option) && is_array($mapping_option)) {
            foreach ($mapping_option as $map) {
                if (isset($map['cognito_group']) && isset($map['wp_role'])
                    && !empty($map['cognito_group']) && !empty($map['wp_role'])) {
                    $mapping[$map['cognito_group']] = $map['wp_role'];
                }
            }
        }

        // If no mapping is configured, use default values
        if (empty($mapping)) {
            $mapping = array(
                'admin' => 'administrator',
                'administrators' => 'administrator',
                'editor' => 'editor',
                'editors' => 'editor',
                'author' => 'author',
                'authors' => 'author',
                'contributor' => 'contributor',
                'contributors' => 'contributor',
                'subscriber' => 'subscriber',
                'subscribers' => 'subscriber'
            );
        }

        return $mapping;
    }
}