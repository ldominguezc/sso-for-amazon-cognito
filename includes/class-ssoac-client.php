<?php
/**
 * HTTP client for the Amazon Cognito OAuth 2.0 endpoints.
 *
 * @package Poolgate_SSO_For_Amazon_Cognito
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Talks to the Cognito Hosted UI endpoints (authorize, token, userInfo, logout).
 */
class SSOAC_Client {

	/**
	 * AWS region, e.g. us-east-1.
	 *
	 * @var string
	 */
	private $region;

	/**
	 * User pool ID, e.g. us-east-1_AbCdEfGhI.
	 *
	 * @var string
	 */
	private $user_pool_id;

	/**
	 * App client ID.
	 *
	 * @var string
	 */
	private $client_id;

	/**
	 * App client secret (optional for public clients).
	 *
	 * @var string
	 */
	private $client_secret;

	/**
	 * Hosted UI domain, without trailing slash.
	 *
	 * @var string
	 */
	private $domain;

	/**
	 * Loads the configuration from the plugin settings.
	 */
	public function __construct() {
		$this->region        = (string) get_option( 'ssoac_region', '' );
		$this->user_pool_id  = (string) get_option( 'ssoac_user_pool_id', '' );
		$this->client_id     = (string) get_option( 'ssoac_client_id', '' );
		$this->client_secret = (string) get_option( 'ssoac_client_secret', '' );
		$this->domain        = untrailingslashit( (string) get_option( 'ssoac_domain', '' ) );
	}

	/**
	 * Whether the minimum settings are present.
	 *
	 * @return bool
	 */
	public function is_configured() {
		return '' !== $this->client_id && '' !== $this->domain;
	}

	/**
	 * Builds the Hosted UI authorization URL (authorization code flow with PKCE).
	 *
	 * @param string $redirect_uri   Callback URL.
	 * @param string $state          Opaque state value.
	 * @param string $code_challenge PKCE S256 code challenge.
	 * @return string
	 */
	public function get_authorization_url( $redirect_uri, $state, $code_challenge ) {
		$params = array(
			'response_type'         => 'code',
			'client_id'             => $this->client_id,
			'redirect_uri'          => $redirect_uri,
			'state'                 => $state,
			'scope'                 => get_option( 'ssoac_scopes', 'openid email' ),
			'code_challenge'        => $code_challenge,
			'code_challenge_method' => 'S256',
		);

		return $this->domain . '/oauth2/authorize?' . http_build_query( $params, '', '&', PHP_QUERY_RFC3986 );
	}

	/**
	 * Exchanges an authorization code for tokens.
	 *
	 * @param string $code          Authorization code.
	 * @param string $redirect_uri  Callback URL used in the authorization request.
	 * @param string $code_verifier PKCE code verifier.
	 * @return array|WP_Error Token response.
	 */
	public function exchange_code_for_tokens( $code, $redirect_uri, $code_verifier ) {
		$headers = array( 'Content-Type' => 'application/x-www-form-urlencoded' );
		$body    = array(
			'grant_type'    => 'authorization_code',
			'client_id'     => $this->client_id,
			'code'          => $code,
			'redirect_uri'  => $redirect_uri,
			'code_verifier' => $code_verifier,
		);

		if ( '' !== $this->client_secret ) {
			$headers['Authorization'] = 'Basic ' . base64_encode( $this->client_id . ':' . $this->client_secret ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
		}

		$response = wp_remote_post(
			$this->domain . '/oauth2/token',
			array(
				'headers' => $headers,
				'body'    => $body,
				'timeout' => 20,
			)
		);

		$data = $this->parse_json_response( $response );
		if ( is_wp_error( $data ) ) {
			return $data;
		}

		if ( empty( $data['access_token'] ) || empty( $data['id_token'] ) ) {
			return new WP_Error( 'ssoac_no_tokens', __( 'Amazon Cognito did not return the expected tokens.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		return $data;
	}

	/**
	 * Fetches the user's attributes from the userInfo endpoint.
	 *
	 * @param string $access_token Access token.
	 * @return array|WP_Error
	 */
	public function get_user_info( $access_token ) {
		$response = wp_remote_get(
			$this->domain . '/oauth2/userInfo',
			array(
				'headers' => array( 'Authorization' => 'Bearer ' . $access_token ),
				'timeout' => 20,
			)
		);

		return $this->parse_json_response( $response );
	}

	/**
	 * Decodes the ID token and validates its claims.
	 *
	 * The token comes straight from the Cognito token endpoint over TLS with
	 * certificate verification, which OpenID Connect Core (3.1.3.7) accepts in
	 * place of signature validation. Issuer, audience, token use and expiry
	 * are still checked.
	 *
	 * @param string $id_token Raw JWT.
	 * @return array|WP_Error Claims.
	 */
	public function validate_id_token( $id_token ) {
		$parts = explode( '.', (string) $id_token );
		if ( 3 !== count( $parts ) ) {
			return new WP_Error( 'ssoac_bad_token', __( 'The ID token is malformed.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		$claims = json_decode( self::base64url_decode( $parts[1] ), true );
		if ( ! is_array( $claims ) ) {
			return new WP_Error( 'ssoac_bad_token', __( 'The ID token is malformed.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		$audience = isset( $claims['aud'] ) ? (array) $claims['aud'] : array();
		if ( ! in_array( $this->client_id, $audience, true ) ) {
			return new WP_Error( 'ssoac_bad_token', __( 'The ID token was issued for a different app client.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		if ( isset( $claims['token_use'] ) && 'id' !== $claims['token_use'] ) {
			return new WP_Error( 'ssoac_bad_token', __( 'The token is not an ID token.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		$leeway = 60;
		if ( empty( $claims['exp'] ) || (int) $claims['exp'] < time() - $leeway ) {
			return new WP_Error( 'ssoac_bad_token', __( 'The ID token has expired.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		$issuer = $this->get_expected_issuer();
		if ( $issuer && ( empty( $claims['iss'] ) || $issuer !== $claims['iss'] ) ) {
			return new WP_Error( 'ssoac_bad_token', __( 'The ID token was issued by a different user pool.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		return $claims;
	}

	/**
	 * Builds the Hosted UI logout URL.
	 *
	 * @param string $logout_uri Where Cognito should send the user afterwards.
	 * @return string
	 */
	public function get_logout_url( $logout_uri ) {
		return $this->domain . '/logout?' . http_build_query(
			array(
				'client_id'  => $this->client_id,
				'logout_uri' => $logout_uri,
			),
			'',
			'&',
			PHP_QUERY_RFC3986
		);
	}

	/**
	 * Expected "iss" claim, or empty string if the user pool is not configured.
	 *
	 * @return string
	 */
	private function get_expected_issuer() {
		if ( '' === $this->user_pool_id ) {
			return '';
		}
		$region = $this->region;
		if ( '' === $region ) {
			$region = strstr( $this->user_pool_id, '_', true );
		}
		return sprintf( 'https://cognito-idp.%1$s.amazonaws.com/%2$s', $region, $this->user_pool_id ); // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Expected "iss" claim; nothing is loaded from this URL.
	}

	/**
	 * Turns an HTTP response into decoded JSON or an error.
	 *
	 * @param array|WP_Error $response Response from wp_remote_*.
	 * @return array|WP_Error
	 */
	private function parse_json_response( $response ) {
		if ( is_wp_error( $response ) ) {
			ssoac_log( 'HTTP error: ' . $response->get_error_message() );
			return $response;
		}

		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		$code = (int) wp_remote_retrieve_response_code( $response );

		if ( ! is_array( $data ) ) {
			return new WP_Error( 'ssoac_bad_response', __( 'Unexpected response from Amazon Cognito.', 'poolgate-sso-for-amazon-cognito' ) );
		}

		if ( $code >= 400 || isset( $data['error'] ) ) {
			$error = isset( $data['error'] ) ? sanitize_key( $data['error'] ) : 'http_' . $code;
			ssoac_log( 'Cognito returned an error: ' . $error );
			return new WP_Error( 'ssoac_' . $error, __( 'Amazon Cognito rejected the request.', 'poolgate-sso-for-amazon-cognito' ), array( 'cognito_error' => $error ) );
		}

		return $data;
	}

	/**
	 * Decodes base64url.
	 *
	 * @param string $value Encoded value.
	 * @return string
	 */
	public static function base64url_decode( $value ) {
		$value = strtr( $value, '-_', '+/' );
		$pad   = strlen( $value ) % 4;
		if ( $pad ) {
			$value .= str_repeat( '=', 4 - $pad );
		}
		return (string) base64_decode( $value ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
	}

	/**
	 * Encodes base64url without padding.
	 *
	 * @param string $value Raw value.
	 * @return string
	 */
	public static function base64url_encode( $value ) {
		return rtrim( strtr( base64_encode( $value ), '+/', '-_' ), '=' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	}
}
