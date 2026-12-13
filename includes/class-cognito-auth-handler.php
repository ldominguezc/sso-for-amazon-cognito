<?php
if (!defined('ABSPATH')) exit;

class Cognito_Auth_Handler {

    private $client;
    private $role_manager;

    public function __construct() {
        $this->client = new Cognito_Client();
        $this->role_manager = new Cognito_Role_Manager();
    }

    public function initiate_login() {
        $state = wp_create_nonce('cognito_auth_state');
        set_transient('cognito_auth_state_' . $state, true, 600);
        $redirect_uri = add_query_arg('cognito_auth', 'callback', home_url('/'));
        $auth_url = $this->client->get_authorization_url($redirect_uri, $state);
        wp_redirect($auth_url);
        exit;
    }

    public function handle_error($error, $error_description) {
        error_log('Cognito Auth Error: ' . $error . ' - ' . $error_description);
        $message = '<h1>' . __('Authentication error with Cognito', 'cognito-auth') . '</h1>';
        $message .= '<p><strong>' . __('Error type:', 'cognito-auth') . '</strong> ' . esc_html($error) . '</p>';

        switch ($error) {
            case 'invalid_scope':
                $message .= '<p>' . __('The requested OAuth scopes are not enabled in your Cognito App Client.', 'cognito-auth') . '</p>';
                $message .= '<p>' . __('Solution:', 'cognito-auth') . '</p>';
                $message .= '<ol>';
                $message .= '<li>' . __('Go to AWS Console → Amazon Cognito → User Pools', 'cognito-auth') . '</li>';
                $message .= '<li>' . __('Select your User Pool and your App Client', 'cognito-auth') . '</li>';
                $message .= '<li>' . __('In "Hosted UI" enable the following scopes: OpenID, Email, Profile', 'cognito-auth') . '</li>';
                $message .= '<li>' . __('Or in WordPress, change the scopes in Settings → Cognito Auth to just "openid"', 'cognito-auth') . '</li>';
                $message .= '</ol>';
                break;
            case 'invalid_request':
                $message .= '<p>' . __('Invalid request. Check your plugin settings.', 'cognito-auth') . '</p>';
                $message .= '<p><strong>' . __('Descripción:', 'cognito-auth') . '</strong> ' . esc_html($error_description) . '</p>';
                break;
            case 'unauthorized_client':
                $message .= '<p>' . __('Unauthorized client. Verify the Client ID and Secret in Settings → Cognito Auth.', 'cognito-auth') . '</p>';
                break;
            case 'access_denied':
                $message .= '<p>' . __('Access denied by the user or insufficient permissions.', 'cognito-auth') . '</p>';
                break;
            default:
                $message .= '<p><strong>' . __('Descripción:', 'cognito-auth') . '</strong> ' . esc_html($error_description) . '</p>';
        }

        $message .= '<p style="margin-top: 30px;"><a href="' . wp_login_url() . '" class="button button-primary">' . __('Volver al login', 'cognito-auth') . '</a></p>';

        wp_die($message);
    }

    public function handle_callback($code) {
        // Verificar state
        if (!isset($_GET['state']) || !get_transient('cognito_auth_state_' . $_GET['state'])) {
            wp_die(__('Authentication error: invalid status', 'cognito-auth'));
        }

        delete_transient('cognito_auth_state_' . $_GET['state']);

        // Intercambiar código por tokens
        $redirect_uri = add_query_arg('cognito_auth', 'callback', home_url('/'));
        $tokens = $this->client->exchange_code_for_tokens($code, $redirect_uri);

        if (!$tokens || !isset($tokens['access_token'])) {
            wp_die(__('Error retrieving Cognito tokens. Please check the error log.', 'cognito-auth'));
        }

        // Obtener información del usuario desde userInfo endpoint
        $user_info = $this->client->get_user_info($tokens['access_token']);

        if (!$user_info) {
            wp_die(__('Error retrieving user information. The "email" scope may not be enabled.', 'cognito-auth'));
        }

        // Decodificar ID token para obtener información adicional
        $id_token_data = array();
        if (isset($tokens['id_token'])) {
            $id_token_data = $this->client->decode_jwt($tokens['id_token']);
        }

        // Combinar información de ambas fuentes
        $complete_user_data = $this->merge_user_data($user_info, $id_token_data);

        // Log de información capturada
        error_log('Cognito Auth: Información completa del usuario capturada: ' . print_r($complete_user_data, true));

        // Intentar obtener email de diferentes fuentes
        $email = $this->extract_email($complete_user_data);

        if (!$email) {
            wp_die(__('No se pudo obtener el email del usuario. Asegúrate de que el scope "email" esté habilitado en Cognito.', 'cognito-auth'));
        }

        // Obtener grupos de Cognito
        $cognito_groups = isset($complete_user_data['cognito:groups'])
            ? $complete_user_data['cognito:groups']
            : array();

        // Log de grupos detectados
        if (!empty($cognito_groups)) {
            error_log('Cognito Auth: Grupos detectados para ' . $email . ': ' . implode(', ', $cognito_groups));
        } else {
            error_log('Cognito Auth: No se detectaron grupos para ' . $email);
        }

        // Crear o actualizar usuario en WordPress
        $user = $this->get_or_create_user($complete_user_data, $email, $cognito_groups);

        if (is_wp_error($user)) {
            wp_die(__('Error al crear usuario: ', 'cognito-auth') . $user->get_error_message());
        }

        // Guardar toda la información adicional en meta fields
        $this->save_user_metadata($user->ID, $complete_user_data);

        // Guardar grupos en user meta para referencia
        if (!empty($cognito_groups)) {
            update_user_meta($user->ID, 'cognito_groups', $cognito_groups);
        }

        // Iniciar sesión
        wp_set_auth_cookie($user->ID, true);
        do_action('wp_login', $user->user_login, $user);

        // Redirigir al dashboard
        wp_redirect(admin_url());
        exit;
    }

    /**
     * Combina información del userInfo endpoint y del ID token
     */
    private function merge_user_data($user_info, $id_token_data) {
        // Priorizar user_info, pero agregar campos del id_token que no estén
        $merged = $user_info;

        if (!empty($id_token_data) && is_array($id_token_data)) {
            foreach ($id_token_data as $key => $value) {
                if (!isset($merged[$key])) {
                    $merged[$key] = $value;
                }
            }
        }

        return $merged;
    }

    /**
     * Extrae el email de la información del usuario
     */
    private function extract_email($user_data) {
        // Intentar obtener email de diferentes fuentes
        if (isset($user_data['email']) && !empty($user_data['email'])) {
            return $user_data['email'];
        }

        if (isset($user_data['username']) && filter_var($user_data['username'], FILTER_VALIDATE_EMAIL)) {
            return $user_data['username'];
        }

        return null;
    }

    /**
     * Crea o actualiza un usuario en WordPress con toda la información disponible
     */
    private function get_or_create_user($user_data, $email, $cognito_groups) {
        $email = sanitize_email($email);
        $user = get_user_by('email', $email);

        if ($user) {
            // Usuario existente - actualizar toda la información
            $this->update_user_profile($user->ID, $user_data);

            // Actualizar roles
            $this->role_manager->assign_roles_from_groups($user->ID, $cognito_groups);

            return $user;
        }

        // Crear nuevo usuario
        $username = $this->generate_username($email);
        $password = wp_generate_password(20, true, true);

        // Preparar datos del usuario para WordPress
        $user_data_wp = array(
            'user_login' => $username,
            'user_email' => $email,
            'user_pass' => $password,
            'first_name' => $this->get_field($user_data, array('given_name', 'name')),
            'last_name' => $this->get_field($user_data, array('family_name', 'surname')),
            'display_name' => $this->get_field($user_data, array('name', 'given_name', 'username'), $username),
            'user_url' => $this->get_field($user_data, array('website', 'url')),
            'description' => $this->get_field($user_data, array('bio', 'description')),
        );

        // Limpiar campos vacíos
        $user_data_wp = array_filter($user_data_wp, function($value) {
            return !empty($value);
        });

        // Asegurar que siempre tenemos login, email y pass
        $user_data_wp['user_login'] = $username;
        $user_data_wp['user_email'] = $email;
        $user_data_wp['user_pass'] = $password;

        $user_id = wp_insert_user($user_data_wp);

        if (is_wp_error($user_id)) {
            return $user_id;
        }

        // Asignar roles basados en grupos de Cognito
        $this->role_manager->assign_roles_from_groups($user_id, $cognito_groups);

        // Marcar como autenticado por Cognito
        update_user_meta($user_id, 'cognito_authenticated', true);

        return get_user_by('id', $user_id);
    }

    /**
     * Actualiza el perfil de un usuario existente
     */
    private function update_user_profile($user_id, $user_data) {
        $user_data_wp = array('ID' => $user_id);

        // Nombre
        $first_name = $this->get_field($user_data, array('given_name', 'name'));
        if ($first_name) {
            $user_data_wp['first_name'] = $first_name;
        }

        // Apellidos
        $last_name = $this->get_field($user_data, array('family_name', 'surname'));
        if ($last_name) {
            $user_data_wp['last_name'] = $last_name;
        }

        // Nombre completo
        $display_name = $this->get_field($user_data, array('name', 'given_name'));
        if ($display_name) {
            $user_data_wp['display_name'] = $display_name;
        }

        // URL del sitio web
        $user_url = $this->get_field($user_data, array('website', 'url'));
        if ($user_url) {
            $user_data_wp['user_url'] = $user_url;
        }

        // Biografía
        $description = $this->get_field($user_data, array('bio', 'description'));
        if ($description) {
            $user_data_wp['description'] = $description;
        }

        // Actualizar solo si hay cambios
        if (count($user_data_wp) > 1) {
            wp_update_user($user_data_wp);
        }
    }

    /**
     * Guarda toda la información adicional del usuario en meta fields
     */
    private function save_user_metadata($user_id, $user_data) {
        // Campos estándar que ya se guardan en wp_users
        $standard_fields = array(
            'user_login', 'user_pass', 'user_email', 'display_name',
            'first_name', 'last_name', 'user_url', 'description'
        );

        // Campos que no queremos guardar como meta
        $excluded_fields = array(
            'aud', 'auth_time', 'exp', 'iat', 'iss', 'jti', 'token_use',
            'cognito:groups' // Se guarda por separado
        );

        // Mapeo de campos de Cognito a nombres más amigables para WordPress
        $field_mapping = array(
            'sub' => 'cognito_sub',
            'cognito:username' => 'cognito_username',
            'username' => 'cognito_username',
            'email_verified' => 'cognito_email_verified',
            'phone_number' => 'phone',
            'phone_number_verified' => 'cognito_phone_verified',
            'given_name' => 'cognito_given_name',
            'family_name' => 'cognito_family_name',
            'middle_name' => 'cognito_middle_name',
            'name' => 'cognito_full_name',
            'nickname' => 'nickname',
            'preferred_username' => 'cognito_preferred_username',
            'profile' => 'cognito_profile_url',
            'picture' => 'profile_picture',
            'website' => 'user_website',
            'gender' => 'gender',
            'birthdate' => 'birthdate',
            'zoneinfo' => 'timezone',
            'locale' => 'locale',
            'address' => 'address',
            'updated_at' => 'cognito_updated_at'
        );

        foreach ($user_data as $key => $value) {
            // Saltar campos estándar y excluidos
            if (in_array($key, $standard_fields) || in_array($key, $excluded_fields)) {
                continue;
            }

            // Saltar valores vacíos
            if (empty($value)) {
                continue;
            }

            // Usar nombre mapeado o el original con prefijo
            $meta_key = isset($field_mapping[$key]) ? $field_mapping[$key] : 'cognito_' . $key;

            // Sanitizar el valor según su tipo
            if (is_array($value)) {
                $meta_value = $value; // WordPress serializa automáticamente arrays
            } elseif (is_bool($value)) {
                $meta_value = $value ? '1' : '0';
            } elseif (is_numeric($value)) {
                $meta_value = $value;
            } else {
                $meta_value = sanitize_text_field($value);
            }

            // Guardar en user meta
            update_user_meta($user_id, $meta_key, $meta_value);

            // Log para debug
            error_log("Cognito Auth: Guardado meta field '{$meta_key}' para usuario {$user_id}");
        }

        // Guardar timestamp de última sincronización
        update_user_meta($user_id, 'cognito_last_sync', current_time('mysql'));

        // Guardar todos los datos raw para referencia (opcional)
        update_user_meta($user_id, 'cognito_raw_data', $user_data);
    }

    /**
     * Obtiene un campo de un array de datos, probando múltiples claves
     */
    private function get_field($data, $keys, $default = '') {
        if (!is_array($keys)) {
            $keys = array($keys);
        }

        foreach ($keys as $key) {
            if (isset($data[$key]) && !empty($data[$key])) {
                return sanitize_text_field($data[$key]);
            }
        }

        return $default;
    }

    /**
     * Genera un username único basado en el email
     */
    private function generate_username($email) {
        $username = sanitize_user(substr($email, 0, strpos($email, '@')));

        if (username_exists($username)) {
            $i = 1;
            while (username_exists($username . $i)) {
                $i++;
            }
            $username = $username . $i;
        }

        return $username;
    }
}