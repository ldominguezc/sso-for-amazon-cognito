<?php
if (!defined('ABSPATH')) exit;

class Cognito_Client {

    private $region;
    private $user_pool_id;
    private $client_id;
    private $client_secret;
    private $domain;

    public function __construct() {
        $this->region = get_option('cognito_region');
        $this->user_pool_id = get_option('cognito_user_pool_id');
        $this->client_id = get_option('cognito_client_id');
        $this->client_secret = get_option('cognito_client_secret');
        $this->domain = get_option('cognito_domain');
    }

    public function get_authorization_url($redirect_uri, $state) {
        // Obtener scopes configurados o usar valores por defecto
        $scopes = get_option('cognito_scopes', 'openid email');

        $params = array(
            'response_type' => 'code',
            'client_id' => $this->client_id,
            'redirect_uri' => $redirect_uri,
            'state' => $state,
            'scope' => $scopes
        );

        return $this->domain . '/oauth2/authorize?' . http_build_query($params);
    }

    public function exchange_code_for_tokens($code, $redirect_uri) {
        $url = $this->domain . '/oauth2/token';

        $auth = base64_encode($this->client_id . ':' . $this->client_secret);

        $params = array(
            'grant_type' => 'authorization_code',
            'client_id' => $this->client_id,
            'code' => $code,
            'redirect_uri' => $redirect_uri
        );

        $response = wp_remote_post($url, array(
            'headers' => array(
                'Content-Type' => 'application/x-www-form-urlencoded',
                'Authorization' => 'Basic ' . $auth
            ),
            'body' => $params,
            'timeout' => 30,
            'sslverify' => false // Solo para desarrollo local - QUITAR EN PRODUCCIÓN
        ));

        if (is_wp_error($response)) {
            error_log('Cognito token exchange error: ' . $response->get_error_message());
            return false;
        }

        $body = json_decode(wp_remote_retrieve_body($response), true);

        if (isset($body['error'])) {
            error_log('Cognito token error: ' . $body['error']);
            return false;
        }

        return $body;
    }

    public function get_user_info($access_token) {
        $url = $this->domain . '/oauth2/userInfo';

        $response = wp_remote_get($url, array(
            'headers' => array(
                'Authorization' => 'Bearer ' . $access_token
            ),
            'timeout' => 30,
            'sslverify' => false // Solo para desarrollo local - QUITAR EN PRODUCCIÓN
        ));

        if (is_wp_error($response)) {
            error_log('Cognito user info error: ' . $response->get_error_message());
            return false;
        }

        return json_decode(wp_remote_retrieve_body($response), true);
    }

    public function decode_jwt($token) {
        $parts = explode('.', $token);

        if (count($parts) !== 3) {
            return false;
        }

        $payload = json_decode(base64_decode(strtr($parts[1], '-_', '+/')), true);

        return $payload;
    }
}