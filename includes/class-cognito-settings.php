<?php
if (!defined('ABSPATH')) exit;

class Cognito_Settings {

    public static function register_settings() {
        // General settings
        register_setting('cognito_auth_settings', 'cognito_auth_enabled');
        register_setting('cognito_auth_settings', 'cognito_region');
        register_setting('cognito_auth_settings', 'cognito_user_pool_id');
        register_setting('cognito_auth_settings', 'cognito_client_id');
        register_setting('cognito_auth_settings', 'cognito_client_secret');
        register_setting('cognito_auth_settings', 'cognito_domain');
        register_setting('cognito_auth_settings', 'cognito_scopes');
        register_setting('cognito_auth_settings', 'cognito_default_role');
        register_setting('cognito_auth_settings', 'cognito_auto_create_roles');
        register_setting('cognito_auth_settings', 'cognito_hide_wp_login');

        // Customizable text settings
        register_setting('cognito_auth_settings', 'cognito_login_title');
        register_setting('cognito_auth_settings', 'cognito_button_text');
        register_setting('cognito_auth_settings', 'cognito_button_description');
        register_setting('cognito_auth_settings', 'cognito_alternative_text');

        // AJAX for role management
        add_action('wp_ajax_cognito_delete_role', array(__CLASS__, 'ajax_delete_role'));
    }

    public static function ajax_delete_role() {
        check_ajax_referer('cognito_settings_nonce', 'nonce');

        if (!current_user_can('manage_options')) {
            wp_send_json_error('You do not have permissions');
        }

        $role_slug = isset($_POST['role_slug']) ? sanitize_text_field($_POST['role_slug']) : '';

        if (empty($role_slug)) {
            wp_send_json_error('Invalid role');
        }

        $role_manager = new Cognito_Role_Manager();
        $result = $role_manager->delete_role($role_slug);

        if ($result) {
            wp_send_json_success('Role deleted successfully');
        } else {
            wp_send_json_error('Could not delete role');
        }
    }

    public static function render_page() {
        if (!current_user_can('manage_options')) {
            return;
        }

        if (isset($_GET['settings-updated'])) {
            add_settings_error(
                'cognito_auth_messages',
                'cognito_auth_message',
                'Settings saved successfully',
                'updated'
            );
        }

        settings_errors('cognito_auth_messages');

        // Get role managers
        $role_manager = new Cognito_Role_Manager();
        $detected_groups = $role_manager->get_detected_groups();
        $created_roles = $role_manager->get_created_roles();
        ?>
        <div class="wrap">
            <h1><?php echo esc_html(get_admin_page_title()); ?></h1>

            <form action="options.php" method="post">
                <?php
                settings_fields('cognito_auth_settings');
                wp_nonce_field('cognito_settings_nonce', 'cognito_settings_nonce');
                ?>

                <h2>General Settings</h2>
                <table class="form-table">
                    <tr>
                        <th scope="row">
                            <label for="cognito_auth_enabled">
                                Enable Cognito Authentication
                            </label>
                        </th>
                        <td>
                            <input type="checkbox"
                                   name="cognito_auth_enabled"
                                   id="cognito_auth_enabled"
                                   value="1"
                                <?php checked(1, get_option('cognito_auth_enabled'), true); ?> />
                            <p class="description">
                                Shows the Cognito login button on the WordPress login page
                            </p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">
                            <label for="cognito_hide_wp_login">
                                Hide Traditional WordPress Login
                            </label>
                        </th>
                        <td>
                            <input type="checkbox"
                                   name="cognito_hide_wp_login"
                                   id="cognito_hide_wp_login"
                                   value="1"
                                <?php checked(1, get_option('cognito_hide_wp_login', false), true); ?> />
                            <p class="description">
                                If enabled, the WordPress login form will be hidden and only the Cognito button will be shown
                                <br>
                                <strong style="color: #d63638;">⚠️ WARNING:</strong>
                                Make sure to test Cognito login before enabling this option. If something fails, you won't be able to access with WordPress users.
                            </p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">
                            <label for="cognito_region">
                                AWS Region
                            </label>
                        </th>
                        <td>
                            <input type="text"
                                   name="cognito_region"
                                   id="cognito_region"
                                   value="<?php echo esc_attr(get_option('cognito_region')); ?>"
                                   class="regular-text"
                                   placeholder="us-east-1" />
                            <p class="description">
                                Example: us-east-1, us-east-2, eu-west-1
                            </p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">
                            <label for="cognito_user_pool_id">
                                User Pool ID
                            </label>
                        </th>
                        <td>
                            <input type="text"
                                   name="cognito_user_pool_id"
                                   id="cognito_user_pool_id"
                                   value="<?php echo esc_attr(get_option('cognito_user_pool_id')); ?>"
                                   class="regular-text"
                                   placeholder="us-east-1_XXXXXXXXX" />
                            <p class="description">
                                (Optional) User Pool ID
                            </p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">
                            <label for="cognito_client_id">
                                App Client ID
                            </label>
                        </th>
                        <td>
                            <input type="text"
                                   name="cognito_client_id"
                                   id="cognito_client_id"
                                   value="<?php echo esc_attr(get_option('cognito_client_id')); ?>"
                                   class="regular-text"
                                   required />
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">
                            <label for="cognito_client_secret">
                                App Client Secret
                            </label>
                        </th>
                        <td>
                            <input type="password"
                                   name="cognito_client_secret"
                                   id="cognito_client_secret"
                                   value="<?php echo esc_attr(get_option('cognito_client_secret')); ?>"
                                   class="regular-text"
                                   required />
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">
                            <label for="cognito_domain">
                                Cognito Domain
                            </label>
                        </th>
                        <td>
                            <input type="url"
                                   name="cognito_domain"
                                   id="cognito_domain"
                                   value="<?php echo esc_attr(get_option('cognito_domain')); ?>"
                                   class="regular-text"
                                   placeholder="https://your-domain.auth.us-east-1.amazoncognito.com"
                                   required />
                            <p class="description">
                                Full Cognito domain URL (without trailing slash)
                            </p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">
                            <label for="cognito_scopes">
                                OAuth Scopes
                            </label>
                        </th>
                        <td>
                            <input type="text"
                                   name="cognito_scopes"
                                   id="cognito_scopes"
                                   value="<?php echo esc_attr(get_option('cognito_scopes', 'openid email')); ?>"
                                   class="regular-text"
                                   placeholder="openid email" />
                            <p class="description">
                                Scopes separated by spaces. Common: "openid email profile" or just "openid"
                                <br>
                                <strong>IMPORTANT:</strong> These scopes must be enabled in your Cognito App Client
                            </p>
                        </td>
                    </tr>
                </table>

                <h2>Login Page Customization</h2>
                <table class="form-table">
                    <tr>
                        <th scope="row">
                            <label for="cognito_login_title">
                                Login Page Title
                            </label>
                        </th>
                        <td>
                            <input type="text"
                                   name="cognito_login_title"
                                   id="cognito_login_title"
                                   value="<?php echo esc_attr(get_option('cognito_login_title', 'Log in')); ?>"
                                   class="regular-text"
                                   placeholder="Log in" />
                            <p class="description">
                                Title shown at the top of the login page (only visible when traditional login is hidden)
                            </p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">
                            <label for="cognito_button_text">
                                Login Button Text
                            </label>
                        </th>
                        <td>
                            <input type="text"
                                   name="cognito_button_text"
                                   id="cognito_button_text"
                                   value="<?php echo esc_attr(get_option('cognito_button_text', 'Continue With Cognito')); ?>"
                                   class="regular-text"
                                   placeholder="Continue With Cognito" />
                            <p class="description">
                                Text displayed on the Cognito login button
                            </p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">
                            <label for="cognito_button_description">
                                Button Description Text
                            </label>
                        </th>
                        <td>
                            <input type="text"
                                   name="cognito_button_description"
                                   id="cognito_button_description"
                                   value="<?php echo esc_attr(get_option('cognito_button_description', 'Login with Cognito')); ?>"
                                   class="regular-text"
                                   placeholder="Login with Cognito" />
                            <p class="description">
                                Description text shown below the login button
                            </p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">
                            <label for="cognito_alternative_text">
                                Alternative Login Text
                            </label>
                        </th>
                        <td>
                            <input type="text"
                                   name="cognito_alternative_text"
                                   id="cognito_alternative_text"
                                   value="<?php echo esc_attr(get_option('cognito_alternative_text', 'Or login with WordPress')); ?>"
                                   class="regular-text"
                                   placeholder="Or login with WordPress" />
                            <p class="description">
                                Text shown when both login methods are available (only visible when traditional login is NOT hidden)
                            </p>
                        </td>
                    </tr>
                </table>

                <div style="background: #e7f3ff; border-left: 4px solid #2271b1; padding: 15px; margin: 20px 0;">
                    <h3 style="margin-top: 0;">Preview of Login Page Texts</h3>
                    <div style="background: white; padding: 20px; border-radius: 4px; max-width: 400px;">
                        <h2 style="text-align: center; color: #50575e; font-size: 24px; margin-bottom: 20px;">
                            <?php echo esc_html(get_option('cognito_login_title', 'Iniciar Sesión')); ?>
                        </h2>
                        <div style="background: #2271b1; color: white; padding: 10px; text-align: center; border-radius: 3px; margin-bottom: 10px;">
                            <?php echo esc_html(get_option('cognito_button_text', 'Continuar con Cognito')); ?>
                        </div>
                        <p style="text-align: center; color: #50575e; font-size: 14px; margin: 0;">
                            <?php echo esc_html(get_option('cognito_button_description', 'Usa tu cuenta de Cognito para acceder')); ?>
                        </p>
                        <?php if (!get_option('cognito_hide_wp_login', false)): ?>
                            <p style="text-align: center; color: #666; font-size: 14px; margin-top: 15px; padding-top: 15px; border-top: 1px solid #ddd;">
                                <?php echo esc_html(get_option('cognito_alternative_text', 'o usa tu cuenta de WordPress')); ?>
                            </p>
                        <?php endif; ?>
                    </div>
                    <p class="description" style="margin-top: 10px;">
                        This is how the texts will appear on the login page
                    </p>
                </div>

                <h2>Role Management</h2>

                <table class="form-table">
                    <tr>
                        <th scope="row">
                            <label for="cognito_auto_create_roles">
                                Automatically Create Roles
                            </label>
                        </th>
                        <td>
                            <input type="checkbox"
                                   name="cognito_auto_create_roles"
                                   id="cognito_auto_create_roles"
                                   value="1"
                                <?php checked(1, get_option('cognito_auto_create_roles', true), true); ?> />
                            <p class="description">
                                If enabled, roles will be automatically created in WordPress matching Cognito groups
                            </p>
                        </td>
                    </tr>

                    <tr>
                        <th scope="row">
                            <label for="cognito_default_role">
                                Default Role
                            </label>
                        </th>
                        <td>
                            <select name="cognito_default_role" id="cognito_default_role">
                                <?php
                                $roles = wp_roles()->roles;
                                $default_role = get_option('cognito_default_role', 'subscriber');
                                foreach ($roles as $role_key => $role_info) {
                                    printf(
                                        '<option value="%s" %s>%s</option>',
                                        esc_attr($role_key),
                                        selected($default_role, $role_key, false),
                                        esc_html($role_info['name'])
                                    );
                                }
                                ?>
                            </select>
                            <p class="description">
                                Role assigned if user has no Cognito group or if the role doesn't exist in WordPress
                            </p>
                        </td>
                    </tr>
                </table>

                <?php if (!empty($detected_groups)): ?>
                    <h3>Detected Cognito Groups</h3>
                    <div class="notice notice-info inline" style="margin: 15px 0; padding: 15px;">
                        <p><strong>Groups found in authenticated users:</strong></p>
                        <p>
                            <?php foreach ($detected_groups as $group): ?>
                                <code style="background: #2271b1; color: white; padding: 5px 10px; margin-right: 5px; border-radius: 3px; display: inline-block; margin-bottom: 5px;">
                                    <?php echo esc_html($group); ?>
                                </code>
                            <?php endforeach; ?>
                        </p>
                        <p class="description">
                            These are the Cognito groups that have been detected. Roles will be created automatically with these names when users authenticate.
                        </p>
                    </div>
                <?php endif; ?>

                <?php if (!empty($created_roles)): ?>
                    <h3>Automatically Created Roles</h3>
                    <table class="widefat" style="margin-top: 15px;">
                        <thead>
                        <tr>
                            <th>Role Slug</th>
                            <th>Name</th>
                            <th>Original Cognito Group</th>
                            <th>Created Date</th>
                            <th>Actions</th>
                        </tr>
                        </thead>
                        <tbody>
                        <?php foreach ($created_roles as $role): ?>
                            <tr>
                                <td><code><?php echo esc_html($role['slug']); ?></code></td>
                                <td><?php echo esc_html($role['name']); ?></td>
                                <td><?php echo esc_html($role['cognito_group']); ?></td>
                                <td><?php echo esc_html($role['created_at']); ?></td>
                                <td>
                                    <button type="button"
                                            class="button delete-cognito-role"
                                            data-role="<?php echo esc_attr($role['slug']); ?>"
                                            style="color: #b32d2e;">
                                        Delete
                                    </button>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                        </tbody>
                    </table>
                    <p class="description" style="margin-top: 10px;">
                        <strong>Note:</strong>
                        When deleting a role, users with that role assigned will lose it. Default WordPress roles cannot be deleted.
                    </p>
                <?php endif; ?>

                <h2 style="margin-top: 30px;">Configuration Information</h2>
                <table class="form-table">
                    <tr>
                        <th scope="row">Callback URL</th>
                        <td>
                            <code style="background: #f0f0f0; padding: 10px; display: block; font-size: 13px;">
                                <?php echo esc_url(add_query_arg('cognito_auth', 'callback', home_url('/'))); ?>
                            </code>
                            <p class="description">
                                Use this URL as "Allowed callback URL" in your AWS Cognito App Client settings
                            </p>
                        </td>
                    </tr>
                    <!--<tr>
                        <th scope="row">Sign out URL</th>
                        <td>
                            <code style="background: #f0f0f0; padding: 10px; display: block; font-size: 13px;">
                                <?php /*echo esc_url(home_url('/')); */?>
                            </code>
                            <p class="description">
                                (Optional) Use this URL as "Allowed sign-out URL" in AWS Cognito
                            </p>
                        </td>
                    </tr>-->
                </table>

                <?php submit_button('Save Settings'); ?>
            </form>

            <hr>
<!--
            <h2>Configuration Verification</h2>-->
            <div style="background: #fff; border: 1px solid #ccc; padding: 15px; border-radius: 4px;">
                <!--<h3>Configuration Checklist:</h3>
                <ul style="list-style: disc; margin-left: 20px;">
                    <li>✓ Configure Client ID and Client Secret</li>
                    <li>✓ Configure Cognito Domain</li>
                    <li>✓ Configure Scopes (must match what's enabled in AWS)</li>
                    <li>✓ Add the Callback URL in AWS Cognito</li>
                    <li>✓ Enable "Authorization code grant" in AWS Cognito</li>
                    <li>✓ Enable OpenID Connect scopes in AWS Cognito</li>
                    <li>✓ Check the "Enable Cognito Authentication" checkbox above</li>
                    <li>✓ Enable "Automatically Create Roles" to create roles based on Cognito groups</li>
                    <li>✓ Customize login page texts if needed</li>
                </ul>-->

                <h3 style="margin-top: 20px;">Current Status:</h3>
                <table class="widefat" style="margin-top: 10px;">
                    <tr>
                        <td><strong>Plugin Enabled:</strong></td>
                        <td>
                            <?php if (get_option('cognito_auth_enabled')): ?>
                                <span style="color: green;">✓ Yes</span>
                            <?php else: ?>
                                <span style="color: red;">✗ No</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>Traditional Form Hidden:</strong></td>
                        <td>
                            <?php if (get_option('cognito_hide_wp_login', false)): ?>
                                <span style="color: orange;">⚠ Yes - Cognito login only</span>
                            <?php else: ?>
                                <span style="color: green;">✓ No - Both methods available</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>Automatic Role Creation:</strong></td>
                        <td>
                            <?php if (get_option('cognito_auto_create_roles', true)): ?>
                                <span style="color: green;">✓ Enabled</span>
                            <?php else: ?>
                                <span style="color: orange;">⚠ Disabled</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>Client ID Configured:</strong></td>
                        <td>
                            <?php if (get_option('cognito_client_id')): ?>
                                <span style="color: green;">✓ Yes</span>
                            <?php else: ?>
                                <span style="color: red;">✗ No</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>Client Secret Configured:</strong></td>
                        <td>
                            <?php if (get_option('cognito_client_secret')): ?>
                                <span style="color: green;">✓ Yes</span>
                            <?php else: ?>
                                <span style="color: red;">✗ No</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>Domain Configured:</strong></td>
                        <td>
                            <?php if (get_option('cognito_domain')): ?>
                                <span style="color: green;">✓ Yes</span>
                            <?php else: ?>
                                <span style="color: red;">✗ No</span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>Configured Scopes:</strong></td>
                        <td>
                            <code><?php echo esc_html(get_option('cognito_scopes', 'openid email')); ?></code>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>Users Authenticated with Cognito:</strong></td>
                        <td>
                            <?php
                            $cognito_users = get_users(array(
                                'meta_key' => 'cognito_authenticated',
                                'meta_value' => true,
                                'count_total' => true
                            ));
                            echo count($cognito_users);
                            ?>
                        </td>
                    </tr>
                    <tr>
                        <td><strong>Automatically Created Roles:</strong></td>
                        <td><?php echo count($created_roles); ?></td>
                    </tr>
                </table>
            </div>

            <div style="background: #e7f3ff; border-left: 4px solid #2271b1; padding: 15px; margin-top: 20px;">
                <h3 style="margin-top: 0;">How does role assignment work?</h3>
                <ol style="margin-left: 20px;">
                    <li>When a user authenticates with Cognito, the plugin retrieves their groups.</li>
                    <li>For each Cognito group, the plugin checks if a role with that name exists in WordPress.</li>
                    <li>If the role exists, it is assigned directly to the user.</li>
                    <li>If the role does NOT exist and "Automatically Create Roles" is enabled, a new role is created with the group name.</li>
                    <li>If the user has no Cognito groups, the default role is assigned.</li>
                </ol>
                <p><strong>Example:</strong></p>
                <ul style="margin-left: 20px;">
                    <li>User with "Administrators" group → "administrators" role is created in WordPress</li>
                    <li>User with "Premium Users" group → "premium_users" role is created in WordPress</li>
                    <li>User with no groups → Default role is assigned (Subscriber)</li>
                </ul>
            </div>

            <?php if (get_option('cognito_hide_wp_login', false)): ?>
                <div style="background: #fff3cd; border-left: 4px solid #ffc107; padding: 15px; margin-top: 20px;">
                    <h3 style="margin-top: 0; color: #856404;">⚠️ Emergency Access</h3>
                    <p>You have hidden the traditional WordPress login form. If you have problems with Cognito and need access:</p>
                    <ol style="margin-left: 20px;">
                        <li>Access the server via FTP or cPanel</li>
                        <li>Go to the folder: wp-content/plugins/</li>
                        <li>Rename the "cognito-authentication" folder to "cognito-authentication-disabled"</li>
                        <li>Log in with your WordPress user normally</li>
                        <li>Disable the "Hide Traditional WordPress Login" option</li>
                        <li>Rename the folder back to "cognito-authentication"</li>
                    </ol>
                </div>
            <?php endif; ?>

            <script>
                jQuery(document).ready(function($) {
                    // Warning when enabling hide traditional login
                    $('#cognito_hide_wp_login').on('change', function() {
                        if ($(this).is(':checked')) {
                            var confirmed = confirm(
                                'Are you sure you want to hide the traditional WordPress login form?\n\n' +
                                'IMPORTANT: Only enable this option if you have successfully tested Cognito login.\n\n' +
                                'If something fails, you will need to access via FTP to disable the plugin.'
                            );

                            if (!confirmed) {
                                $(this).prop('checked', false);
                            }
                        }
                    });

                    // Delete role created by Cognito
                    $('.delete-cognito-role').on('click', function() {
                        var button = $(this);
                        var roleSlug = button.data('role');

                        if (!confirm('Are you sure you want to delete this role? Users with this role assigned will lose it.')) {
                            return;
                        }

                        button.prop('disabled', true).text('Deleting...');

                        $.ajax({
                            url: ajaxurl,
                            type: 'POST',
                            data: {
                                action: 'cognito_delete_role',
                                nonce: '<?php echo wp_create_nonce('cognito_settings_nonce'); ?>',
                                role_slug: roleSlug
                            },
                            success: function(response) {
                                if (response.success) {
                                    button.closest('tr').fadeOut(function() {
                                        $(this).remove();
                                    });
                                    alert('Role deleted successfully');
                                } else {
                                    alert('Error: ' + response.data);
                                    button.prop('disabled', false).text('Delete');
                                }
                            },
                            error: function() {
                                alert('Connection error');
                                button.prop('disabled', false).text('Delete');
                            }
                        });
                    });
                });
            </script>
        </div>
        <?php
    }
}