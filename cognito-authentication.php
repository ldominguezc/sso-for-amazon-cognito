<?php
/**
 * Plugin Name: Cognito Authentication
 * Plugin URI:
 * Description: User authentication with AWS Cognito and automatic role assignment
 * Version: 1.2.1
 * Author: Luis
 * Author URI: https://github.com/ldominguezc
 * License: GPL-2.0+
 * License URI: http://www.gnu.org/licenses/gpl-2.0.txt
 * Text Domain: cognito-auth
 */

// Evitar acceso directo
if (!defined('ABSPATH')) {
    exit;
}

// constants
define('COGNITO_AUTH_VERSION', '1.2.0');
define('COGNITO_AUTH_PLUGIN_DIR', plugin_dir_path(__FILE__));
define('COGNITO_AUTH_PLUGIN_URL', plugin_dir_url(__FILE__));

// Plugin principal class
class Cognito_Auth_Plugin {

    private static $instance = null;

    public static function get_instance() {
        if (null === self::$instance) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct() {
        $this->load_dependencies();
        $this->init_hooks();
    }

    private function load_dependencies() {
        require_once COGNITO_AUTH_PLUGIN_DIR . 'includes/class-cognito-client.php';
        require_once COGNITO_AUTH_PLUGIN_DIR . 'includes/class-cognito-auth-handler.php';
        require_once COGNITO_AUTH_PLUGIN_DIR . 'includes/class-cognito-settings.php';
        require_once COGNITO_AUTH_PLUGIN_DIR . 'includes/class-cognito-role-manager.php';
    }

    private function init_hooks() {
        add_action('init', array($this, 'init_plugin'));
        add_action('admin_menu', array($this, 'add_admin_menu'));
        add_action('admin_init', array($this, 'register_settings'));

        // Authentication hooks
        add_action('login_form', array($this, 'add_cognito_login_button'));
        add_action('init', array($this, 'handle_cognito_callback'));

        // Hide traditional login form if configured
        if (get_option('cognito_hide_wp_login', false)) {
            add_action('login_head', array($this, 'hide_traditional_login_form'));
            add_filter('login_message', array($this, 'replace_login_form_with_cognito'));
        }

        //Activation and deactivation
        register_activation_hook(__FILE__, array($this, 'activate'));
        register_deactivation_hook(__FILE__, array($this, 'deactivate'));

        // LOGOUT: Interceptar el proceso de logout ANTES de que ocurra
        add_action('login_form_logout', array($this, 'intercept_logout'), 1);
        // Página intermedia de logout de Cognito
        add_action('init', array($this, 'register_cognito_logout_page'));
        add_action('template_redirect', array($this, 'handle_cognito_logout_page'));


    }

    public function init_plugin() {
        load_plugin_textdomain('cognito-auth', false, dirname(plugin_basename(__FILE__)) . '/languages');
    }

    public function add_admin_menu() {
        add_options_page(
            __('Cognito Authentication', 'cognito-auth'),
            __('Cognito Auth', 'cognito-auth'),
            'manage_options',
            'cognito-auth-settings',
            array($this, 'render_settings_page')
        );
    }

    public function register_settings() {
        Cognito_Settings::register_settings();
    }

    public function render_settings_page() {
        Cognito_Settings::render_page();
    }

    public function add_cognito_login_button() {
        if (!get_option('cognito_auth_enabled')) {
            return;
        }

        // If it's configured to hide the traditional login, we won't show anything here
        // because it is handled in replace_login_form_with_cognito()
        if (get_option('cognito_hide_wp_login', false)) {
            return;
        }

        $login_url = add_query_arg('cognito_auth', 'login', home_url('/'));
        ?>
        <div style="margin: 20px 0; text-align: center;">
            <a href="<?php echo esc_url($login_url); ?>"
               class="button button-primary button-large"
               style="width: 100%; text-align: center;">
                <?php
                    $str = esc_attr(get_option('cognito_button_text', 'Continue With Cognito'));
                    if($str == ''){
                        echo 'Continue With Cognito';
                    }
                    else{
                        echo $str;
                    }
                ?>
            </a>
        </div>
        <div style="margin: 20px 0; text-align: center; color: #666;">
            <?php
                $str = esc_attr(get_option('cognito_alternative_text', 'Or login with WordPress'));
                if($str == ''){
                    echo 'Or login with WordPress';
                }
                else{
                    echo $str;
                }
            ?>
        </div>
        <?php
    }

    public function hide_traditional_login_form() {
        if (!get_option('cognito_auth_enabled') || !get_option('cognito_hide_wp_login', false)) {
            return;
        }
        ?>
        <style type="text/css">
            /* Ocultar el formulario de login tradicional */
            #loginform,
            #login form,
            .login form,
            #registerform,
            #lostpasswordform,
            .login .message,
            .login .notice,
            #nav,
            #backtoblog,
            .privacy-policy-page-link {
                display: none !important;
            }

            /* Centrar el contenedor de login de Cognito */
            #login {
                width: 400px;
            }

            .cognito-login-container {
                background: #fff;
                padding: 26px 24px 46px;
                box-shadow: 0 1px 3px rgba(0,0,0,.04);
                margin-top: 20px;
            }

            .cognito-login-title {
                text-align: center;
                font-size: 24px;
                margin-bottom: 25px;
                padding: 0;
                font-weight: 400;
                line-height: 1.3;
                color: #50575e;
            }

            .cognito-login-button {
                background: #2271b1;
                border-color: #2271b1;
                color: #fff;
                text-decoration: none;
                font-size: 14px;
                line-height: 2.30769231;
                min-height: 32px;
                padding: 0 12px;
                display: block;
                text-align: center;
                border-radius: 3px;
                border-width: 1px;
                border-style: solid;
                cursor: pointer;
                transition: all 0.2s;
            }

            .cognito-login-button:hover {
                background: #135e96;
                border-color: #135e96;
                color: #fff;
            }

            .cognito-login-description {
                text-align: center;
                margin-top: 20px;
                color: #50575e;
                font-size: 14px;
            }
            #nav.cognito-show,
            #backtoblog.cognito-show {
                display: block !important;
            }
        </style>
        <?php
    }

    public function replace_login_form_with_cognito($message) {
        if (!get_option('cognito_auth_enabled') || !get_option('cognito_hide_wp_login', false)) {
            return $message;
        }

        // Solo en la página de login, no en registro o recuperación de contraseña
        if (!isset($_GET['action'])) {
            $login_url = add_query_arg('cognito_auth', 'login', home_url('/'));

            ob_start();
            ?>
            <div class="cognito-login-container">
                <h2 class="cognito-login-title">
                    <?php
                        $str = esc_attr(get_option('cognito_login_title', 'Log in'));
                        if($str == ''){
                            echo 'Log in';
                        }
                        else{
                            echo $str;
                        }
                    ?>
                </h2>
                <a href="<?php echo esc_url($login_url); ?>" class="cognito-login-button">
                    <?php
                        $str = esc_attr(get_option('cognito_button_text', 'Continue With Cognito'));
                        if($str == ''){
                            echo 'Continue With Cognito';
                        }
                        else{
                            echo $str;
                        }
                    ?>
                </a>
                <p class="cognito-login-description">
                    <?php
                        $str = esc_attr(get_option('cognito_button_description', 'Login with Cognito'));
                        if($str == ''){
                            echo 'Login with Cognito';
                        }
                        else{
                            echo $str;
                        }
                    ?>
                </p>
            </div>
            <?php
            return ob_get_clean();
        }

        return $message;
    }

    public function handle_cognito_callback() {
        if (isset($_GET['cognito_auth'])) {
            $handler = new Cognito_Auth_Handler();

            if ($_GET['cognito_auth'] === 'login') {
                $handler->initiate_login();
            } elseif ($_GET['cognito_auth'] === 'callback') {
                if (isset($_GET['error'])) {
                    $handler->handle_error($_GET['error'], isset($_GET['error_description']) ? $_GET['error_description'] : '');
                } elseif (isset($_GET['code'])) {
                    $handler->handle_callback($_GET['code']);
                }
            }
        }
    }

    public function activate() {
        // Initial configuration
        if (!get_option('cognito_auth_enabled')) {
            add_option('cognito_auth_enabled', false);
        }
        if (!get_option('cognito_scopes')) {
            add_option('cognito_scopes', 'openid email');
        }
        if (!get_option('cognito_auto_create_roles')) {
            add_option('cognito_auto_create_roles', true);
        }
        if (!get_option('cognito_hide_wp_login')) {
            add_option('cognito_hide_wp_login', false);
        }

        flush_rewrite_rules();
    }

    public function deactivate() {
        flush_rewrite_rules();
    }


    /**
     * Interceptar el logout ANTES de que WordPress lo procese
     */
    public function intercept_logout() {
        // Verificar nonce de WordPress
        check_admin_referer('log-out');

        $user_id = get_current_user_id();

        if (!$user_id) {
            return; // Dejar que WordPress maneje el logout normal
        }

        $cognito_authenticated = get_user_meta($user_id, 'cognito_authenticated', true);

        if (!$cognito_authenticated) {
            return; // Usuario no autenticado con Cognito, logout normal
        }

        // Usuario autenticado con Cognito - redirigir a página intermedia
        $client_id = get_option('cognito_client_id');
        $cognito_domain = get_option('cognito_domain');

        if (empty($client_id) || empty($cognito_domain)) {
            error_log('Cognito Auth: Cannot logout from Cognito - missing configuration');
            return;
        }

        // Hacer logout de WordPress primero
        wp_logout();

        // Guardar información en un transient temporal con un ID único
        $logout_id = wp_generate_password(20, false);
        set_transient('cognito_logout_' . $logout_id, array(
            'client_id' => $client_id,
            'cognito_domain' => $cognito_domain,
            'logout_uri' => home_url('/'),
        ), 300); // 5 minutos

        // Redirigir a nuestra página intermedia
        $redirect_url = add_query_arg('cognito_logout_id', $logout_id, home_url('/'));
        wp_redirect($redirect_url);
        exit;
    }

    /**
     * Registrar query var para la página de logout
     */
    public function register_cognito_logout_page() {
        add_rewrite_tag('%cognito_logout_id%', '([^&]+)');
    }

    /**
     * Manejar la página intermedia de logout de Cognito
     */
    public function handle_cognito_logout_page() {
        $logout_id = get_query_var('cognito_logout_id');

        if (empty($logout_id)) {
            return;
        }

        // Obtener datos del transient
        $logout_data = get_transient('cognito_logout_' . $logout_id);

        if (!$logout_data) {
            // Transient expirado o inválido, redirigir a home
            wp_redirect(home_url('/'));
            exit;
        }

        // Eliminar el transient
        delete_transient('cognito_logout_' . $logout_id);

        $cognito_logout_url = rtrim($logout_data['cognito_domain'], '/') . '/logout?' . http_build_query(array(
                'client_id' => $logout_data['client_id'],
                'logout_uri' => $logout_data['logout_uri'],
            ));

        $return_url = $logout_data['logout_uri'];

        error_log('Cognito Auth: Displaying logout page');
        error_log('Cognito Logout URL: ' . $cognito_logout_url);
        error_log('Return URL: ' . $return_url);

        // Mostrar página HTML de logout
        $this->render_logout_page($cognito_logout_url, $return_url);
        exit;
    }

    /**
     * Renderizar página de logout con auto-redirect
     */
    private function render_logout_page($cognito_logout_url, $return_url) {
        $site_name = get_bloginfo('name');
        ?>
        <!DOCTYPE html>
        <html <?php language_attributes(); ?>>
        <head>
            <meta charset="<?php bloginfo('charset'); ?>">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Cerrando sesión - <?php echo esc_html($site_name); ?></title>
            <style>
                * { margin: 0; padding: 0; box-sizing: border-box; }
                body {
                    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen-Sans, Ubuntu, Cantarell, "Helvetica Neue", sans-serif;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    min-height: 100vh;
                    background: #f0f0f1;
                    color: #50575e;
                }
                .logout-container {
                    text-align: center;
                    background: white;
                    padding: 50px 40px;
                    border-radius: 8px;
                    box-shadow: 0 1px 3px rgba(0,0,0,0.13);
                    max-width: 400px;
                    width: 90%;
                }
                .spinner {
                    border: 4px solid #f3f3f3;
                    border-top: 4px solid #2271b1;
                    border-radius: 50%;
                    width: 50px;
                    height: 50px;
                    animation: spin 1s linear infinite;
                    margin: 0 auto 30px;
                }
                @keyframes spin {
                    0% { transform: rotate(0deg); }
                    100% { transform: rotate(360deg); }
                }
                h2 {
                    color: #1d2327;
                    margin: 0 0 10px;
                    font-size: 24px;
                    font-weight: 400;
                }
                p {
                    color: #646970;
                    font-size: 14px;
                    line-height: 1.5;
                }
                .debug {
                    margin-top: 20px;
                    padding: 15px;
                    background: #f6f7f7;
                    border-radius: 4px;
                    font-size: 12px;
                    text-align: left;
                    color: #646970;
                    display: none; /* Oculto por defecto */
                }
                .debug.show { display: block; }
                .debug-title {
                    font-weight: 600;
                    margin-bottom: 8px;
                    color: #1d2327;
                }
                .debug-item {
                    margin: 5px 0;
                    word-break: break-all;
                }
            </style>
        </head>
        <body>
        <div class="logout-container">
            <div class="spinner"></div>
            <h2>Logging out securely</h2>
            <p>One moment please, we are securely closing your session.</p>
        </div>

        <script>
            (function() {
                var logoutUrl = <?php echo json_encode($cognito_logout_url); ?>;
                var returnUrl = <?php echo json_encode($return_url); ?>;
                var attempts = 0;
                var maxAttempts = 3;

                // Mostrar debug en consola
                console.log('=== Cognito Logout Debug ===');
                console.log('Logout URL:', logoutUrl);
                console.log('Return URL:', returnUrl);


                // Método 1: Redirección directa
                function tryDirectRedirect() {
                    attempts++;
                    setTimeout(function() {
                        window.location.href = logoutUrl;
                    }, 1000);

                    // Si después de 3 segundos sigue aquí, intentar método iframe
                    setTimeout(function() {
                        if (attempts < maxAttempts) {
                            tryIframeMethod();
                        } else {
                            forceReturnHome();
                        }
                    }, 3000);
                }

                // Método 2: Iframe invisible
                function tryIframeMethod() {
                    attempts++;
                    var iframe = document.createElement('iframe');
                    iframe.style.display = 'none';
                    iframe.style.width = '0';
                    iframe.style.height = '0';
                    iframe.src = logoutUrl;
                    iframe.onload = function() {
                        setTimeout(function() {
                            window.location.href = returnUrl;
                        }, 1000);
                    };
                    iframe.onerror = function() {
                        if (attempts < maxAttempts) {
                            setTimeout(tryDirectRedirect, 1000);
                        } else {
                            forceReturnHome();
                        }
                    };
                    document.body.appendChild(iframe);
                    setTimeout(function() {
                        if (attempts >= maxAttempts) {
                            forceReturnHome();
                        }
                    }, 4000);
                }
                function forceReturnHome() {
                    setTimeout(function() {
                        window.location.href = returnUrl;
                    }, 1000);
                }
                tryDirectRedirect();
                setTimeout(function() {
                    document.getElementById('debug').classList.add('show');
                }, 5000);

            })();
        </script>
        </body>
        </html>
        <?php
    }
}

// Initialize the plugin
function cognito_auth_init() {
    return Cognito_Auth_Plugin::get_instance();
}
add_action('plugins_loaded', 'cognito_auth_init');