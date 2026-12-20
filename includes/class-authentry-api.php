<?php
/**
 * REST API endpoints for Authentry.
 *
 * Registers and handles all REST routes under the authentry/v1 namespace.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */
defined( 'ABSPATH' ) || exit;

/**
 * REST API handler class.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_API {

	/**
	 * WebAuthn auth handler.
	 *
	 * @since 1.0.0
	 * @var   Authentry_Auth
	 */
	private Authentry_Auth $auth;

	/**
	 * REST API namespace.
	 *
	 * @since 1.0.0
	 * @var   string
	 */
	private const NAMESPACE = 'authentry/v1';

	/**
	 * Constructor.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  Authentry_Auth $auth Auth handler.
	 */
	public function __construct( Authentry_Auth $auth ) {
		$this->auth = $auth;
	}

	/**
	 * Register WordPress hooks.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		add_action( 'rest_api_init', [ $this, 'register_routes' ] );
		add_filter( 'rest_post_dispatch', [ $this, 'maybe_add_retry_after_header' ], 10, 3 );
	}

	/**
	 * Register all REST API routes.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function register_routes(): void {
		// Registration challenge.
		register_rest_route(
			self::NAMESPACE,
			'/register/challenge',
			[
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'handle_register_challenge' ],
				'permission_callback' => [ $this, 'require_logged_in' ],
			]
		);

		// Registration verification.
		register_rest_route(
			self::NAMESPACE,
			'/register/verify',
			[
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'handle_register_verify' ],
				'permission_callback' => [ $this, 'require_logged_in' ],
				'args'                => [
					'credential'   => [
						'required' => true,
						'type'     => 'object',
					],
					'device_name'  => [
						'required'          => false,
						'type'              => 'string',
						'sanitize_callback' => 'sanitize_text_field',
						'default'           => '',
					],
					'session_token' => [
						'required' => true,
						'type'     => 'string',
						'sanitize_callback' => 'sanitize_text_field',
					],
				],
			]
		);

		// Registration challenge for wp-login.php signup (no account yet; option + nonce + rate limit).
		register_rest_route(
			self::NAMESPACE,
			'/register/signup-challenge',
			[
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'handle_register_signup_challenge' ],
				'permission_callback' => '__return_true',
				'args'                => [
					'provisional_login'   => [
						'required'          => false,
						'type'              => 'string',
						'sanitize_callback' => static function ( $value ) {
							return sanitize_user( is_string( $value ) ? $value : '', true );
						},
					],
					'provisional_display' => [
						'required'          => false,
						'type'              => 'string',
						'sanitize_callback' => 'sanitize_text_field',
					],
				],
			]
		);

		// Authentication challenge.
		register_rest_route(
			self::NAMESPACE,
			'/auth/challenge',
			[
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'handle_auth_challenge' ],
				'permission_callback' => '__return_true',
				'args'                => [
					'username_or_email' => [
						'required'          => false,
						'type'              => 'string',
						'sanitize_callback' => 'sanitize_text_field',
					],
					// Set by username-field suggestions; selects a separate rate-limit bucket.
					'mode'              => [
						'required' => false,
						'type'     => 'string',
						'enum'     => [ 'conditional' ],
					],
				],
			]
		);

		// Authentication verification.
		register_rest_route(
			self::NAMESPACE,
			'/auth/verify',
			[
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'handle_auth_verify' ],
				'permission_callback' => '__return_true',
				'args'                => [
					'credential'    => [
						'required' => true,
						'type'     => 'object',
					],
					'session_token' => [
						'required'          => true,
						'type'              => 'string',
						'sanitize_callback' => 'sanitize_text_field',
					],
					'remember'      => [
						'required' => false,
						'type'     => 'boolean',
						'default'  => false,
					],
					'redirect_to'   => [
						'required'          => false,
						'type'              => 'string',
						'sanitize_callback' => static function ( $value ) {
							return is_string( $value ) ? esc_url_raw( $value ) : '';
						},
					],
				],
			]
		);

		// Delete credential.
		register_rest_route(
			self::NAMESPACE,
			'/credential/(?P<id>\d+)',
			[
				'methods'             => \WP_REST_Server::DELETABLE,
				'callback'            => [ $this, 'handle_delete_credential' ],
				'permission_callback' => [ $this, 'require_logged_in' ],
				'args'                => [
					'id' => [
						'required'          => true,
						'type'              => 'integer',
						'sanitize_callback' => 'absint',
						'minimum'           => 1,
					],
					'user_id' => [
						'required'          => false,
						'type'              => 'integer',
						'sanitize_callback' => 'absint',
					],
				],
			]
		);

		// Rename credential.
		register_rest_route(
			self::NAMESPACE,
			'/credential/(?P<id>\d+)/rename',
			[
				'methods'             => \WP_REST_Server::CREATABLE,
				'callback'            => [ $this, 'handle_rename_credential' ],
				'permission_callback' => [ $this, 'require_logged_in' ],
				'args'                => [
					'id'          => [
						'required'          => true,
						'type'              => 'integer',
						'sanitize_callback' => 'absint',
						'minimum'           => 1,
					],
					'device_name' => [
						'required'          => true,
						'type'              => 'string',
						'sanitize_callback' => 'sanitize_text_field',
					],
					'user_id'     => [
						'required'          => false,
						'type'              => 'integer',
						'sanitize_callback' => 'absint',
					],
				],
			]
		);

		// List credentials (optional user_id for admins managing another profile).
		register_rest_route(
			self::NAMESPACE,
			'/credentials',
			[
				[
					'methods'             => \WP_REST_Server::READABLE,
					'callback'            => [ $this, 'handle_list_credentials' ],
					'permission_callback' => [ $this, 'require_logged_in' ],
					'args'                => [
						'user_id' => [
							'required'          => false,
							'type'              => 'integer',
							'sanitize_callback' => 'absint',
						],
					],
				],
				[
					'methods'             => \WP_REST_Server::DELETABLE,
					'callback'            => [ $this, 'handle_delete_all_credentials' ],
					'permission_callback' => [ $this, 'require_logged_in' ],
					'args'                => [
						'user_id' => [
							'required'          => true,
							'type'              => 'integer',
							'sanitize_callback' => 'absint',
							'minimum'           => 1,
						],
					],
				],
			]
		);
	}

	// =========================================================================
	// PERMISSION CALLBACKS
	// =========================================================================

	/**
	 * Permission callback: require logged-in user.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return bool|\WP_Error True if logged in, WP_Error otherwise.
	 */
	public function require_logged_in() {
		if ( ! is_user_logged_in() ) {
			return new \WP_Error(
				'rest_forbidden',
				__( 'You must be logged in.', 'authentry' ),
				[ 'status' => 401 ]
			);
		}
		return true;
	}

	// =========================================================================
	// ROUTE HANDLERS
	// =========================================================================

	/**
	 * Handle POST /register/challenge.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_REST_Request $request The REST request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function handle_register_challenge( \WP_REST_Request $request ) {
		$nonce_check = $this->verify_nonce_required( $request );
		if ( is_wp_error( $nonce_check ) ) {
			return $nonce_check;
		}

		$rate = $this->enforce_bucket( 'register' );
		if ( is_wp_error( $rate ) ) {
			return $rate;
		}

		$user_id = get_current_user_id();

		// Check user is allowed to register passkeys.
		if ( ! $this->auth->user_can_register_passkey( $user_id ) ) {
			return new \WP_Error(
				'not_allowed',
				__( 'Your account role is not permitted to register passkeys.', 'authentry' ),
				[ 'status' => 403 ]
			);
		}

		$result = $this->auth->generate_registration_challenge( $user_id );

		if ( is_wp_error( $result ) ) {
			return $this->wp_error_to_rest_error( $result );
		}

		return new \WP_REST_Response( $result, 200 );
	}

	/**
	 * Handle POST /register/signup-challenge (anonymous, wp-login.php register flow).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_REST_Request $request The REST request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function handle_register_signup_challenge( \WP_REST_Request $request ) {
		// Only expose when the admin setting enables the core registration integration.
		if ( '1' !== authentry_get( 'enable_register_form', '1' ) ) {
			return new \WP_Error(
				'feature_disabled',
				__( 'Passkey signup from the registration form is disabled.', 'authentry' ),
				[ 'status' => 403 ]
			);
		}

		if ( authentry_is_password_first_required() ) {
			return new \WP_Error(
				'not_allowed',
				__( 'Passkey signup is unavailable while password login is required before the first passkey.', 'authentry' ),
				[ 'status' => 403 ]
			);
		}

		// Require an explicit REST nonce (do not treat a missing nonce as valid for this anonymous endpoint).
		$nonce = $request->get_header( 'X-WP-Nonce' );
		if ( empty( $nonce ) ) {
			$nonce = sanitize_text_field( $request->get_param( 'nonce' ) ?? '' );
		}
		if ( empty( $nonce ) || false === wp_verify_nonce( $nonce, 'wp_rest' ) ) {
			return new \WP_Error(
				'invalid_nonce',
				__( 'Security check failed. Please refresh the page.', 'authentry' ),
				[ 'status' => 403 ]
			);
		}

		$rate = $this->enforce_bucket( 'register' );
		if ( is_wp_error( $rate ) ) {
			return $rate;
		}

		$login_raw   = (string) $request->get_param( 'provisional_login' );
		$display_raw = (string) $request->get_param( 'provisional_display' );

		$result = $this->auth->generate_signup_registration_challenge( $login_raw, $display_raw );

		if ( is_wp_error( $result ) ) {
			return $this->wp_error_to_rest_error( $result );
		}

		return new \WP_REST_Response( $result, 200 );
	}

	/**
	 * Handle POST /register/verify.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_REST_Request $request The REST request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function handle_register_verify( \WP_REST_Request $request ) {
		$rate = $this->enforce_bucket( 'register' );
		if ( is_wp_error( $rate ) ) {
			return $rate;
		}

		// Verify nonce.
		$nonce_check = $this->verify_nonce_required( $request );
		if ( is_wp_error( $nonce_check ) ) {
			return $nonce_check;
		}

		$user_id       = get_current_user_id();
		$credential    = $request->get_param( 'credential' );
		$session_token = $this->auth->sanitize_challenge_session_token( (string) ( $request->get_param( 'session_token' ) ?? '' ) );
		$device_name   = sanitize_text_field( $request->get_param( 'device_name' ) ?: '' );

		if ( ! is_array( $credential ) ) {
			return new \WP_Error(
				'invalid_credential',
				__( 'Invalid credential format.', 'authentry' ),
				[ 'status' => 400 ]
			);
		}

		if ( '' === $session_token ) {
			return new \WP_Error(
				'missing_session_token',
				__( 'Session token is required.', 'authentry' ),
				[ 'status' => 400 ]
			);
		}

		$result = $this->auth->verify_registration( $user_id, $credential, $session_token, $device_name );

		if ( is_wp_error( $result ) ) {
			return $this->wp_error_to_rest_error( $result );
		}

		return new \WP_REST_Response( $result, 201 );
	}

	/**
	 * Handle POST /auth/challenge.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_REST_Request $request The REST request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function handle_auth_challenge( \WP_REST_Request $request ) {
		// Page loads must not use up the sign-in button's limit.
		$is_conditional = 'conditional' === $request->get_param( 'mode' );
		$rate           = $is_conditional
			? $this->enforce_bucket( 'auth_conditional', 2 )
			: $this->enforce_bucket( 'auth_challenge' );
		if ( is_wp_error( $rate ) ) {
			return $rate;
		}

		// Conditional requests are always usernameless, so the extra bucket cannot be used to probe accounts.
		$username_or_email = $is_conditional ? '' : sanitize_text_field( $request->get_param( 'username_or_email' ) );
		$usernameless_on   = '1' === authentry_get( 'enable_usernameless_login', '1' );

		if ( empty( $username_or_email ) && ! $usernameless_on ) {
			return new \WP_Error(
				'missing_username',
				__( 'Username or email is required.', 'authentry' ),
				[ 'status' => 400 ]
			);
		}

		$result = $this->auth->generate_auth_challenge( $username_or_email );

		if ( is_wp_error( $result ) ) {
			return $this->wp_error_to_rest_error( $result );
		}

		return new \WP_REST_Response( $result, 200 );
	}

	/**
	 * Handle POST /auth/verify.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_REST_Request $request The REST request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function handle_auth_verify( \WP_REST_Request $request ) {
		$rate = $this->enforce_bucket( 'auth_verify' );
		if ( is_wp_error( $rate ) ) {
			return $rate;
		}

		// Verify nonce.
		$nonce_check = $this->verify_nonce( $request );
		if ( is_wp_error( $nonce_check ) ) {
			return $nonce_check;
		}

		$credential    = $request->get_param( 'credential' );
		$session_token = $this->auth->sanitize_challenge_session_token( (string) ( $request->get_param( 'session_token' ) ?? '' ) );
		$remember      = (bool) $request->get_param( 'remember' );

		// "always" and "never" are decided by the server, whatever the client sends.
		$remember_mode = authentry_get( 'passkey_remember_me', 'checkbox' );
		if ( 'always' === $remember_mode ) {
			$remember = true;
		} elseif ( 'never' === $remember_mode ) {
			$remember = false;
		}

		if ( ! is_array( $credential ) ) {
			return new \WP_Error(
				'invalid_credential',
				__( 'Invalid credential format.', 'authentry' ),
				[ 'status' => 400 ]
			);
		}

		if ( empty( $session_token ) ) {
			return new \WP_Error(
				'missing_session_token',
				__( 'Session token is required.', 'authentry' ),
				[ 'status' => 400 ]
			);
		}

		$redirect_to = (string) ( $request->get_param( 'redirect_to' ) ?? '' );

		$result = $this->auth->verify_authentication( $credential, $session_token, $remember, $redirect_to );

		if ( is_wp_error( $result ) ) {
			return $this->wp_error_to_rest_error( $result );
		}

		return new \WP_REST_Response( $result, 200 );
	}

	/**
	 * Handle DELETE /credential/{id}.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_REST_Request $request The REST request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function handle_delete_credential( \WP_REST_Request $request ) {
		$rate = $this->enforce_bucket( 'manage', 3 );
		if ( is_wp_error( $rate ) ) {
			return $rate;
		}

		// Verify nonce.
		$nonce_check = $this->verify_nonce_required( $request );
		if ( is_wp_error( $nonce_check ) ) {
			return $nonce_check;
		}

		$credential_id = absint( $request->get_param( 'id' ) );
		$user_id       = $this->resolve_manage_user_id( $request );
		if ( is_wp_error( $user_id ) ) {
			return $user_id;
		}

		$result = $this->auth->delete_credential( $credential_id, $user_id );

		if ( is_wp_error( $result ) ) {
			return $this->wp_error_to_rest_error( $result );
		}

		return new \WP_REST_Response( [ 'success' => true ], 200 );
	}

	/**
	 * Handle POST /credential/{id}/rename.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_REST_Request $request The REST request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function handle_rename_credential( \WP_REST_Request $request ) {
		$rate = $this->enforce_bucket( 'manage', 3 );
		if ( is_wp_error( $rate ) ) {
			return $rate;
		}

		// Verify nonce.
		$nonce_check = $this->verify_nonce_required( $request );
		if ( is_wp_error( $nonce_check ) ) {
			return $nonce_check;
		}

		$credential_id = absint( $request->get_param( 'id' ) );
		$user_id       = $this->resolve_manage_user_id( $request );
		if ( is_wp_error( $user_id ) ) {
			return $user_id;
		}
		$device_name = sanitize_text_field( $request->get_param( 'device_name' ) );

		if ( empty( $device_name ) ) {
			return new \WP_Error(
				'missing_device_name',
				__( 'Device name is required.', 'authentry' ),
				[ 'status' => 400 ]
			);
		}

		$result = $this->auth->rename_credential( $credential_id, $user_id, $device_name );

		if ( is_wp_error( $result ) ) {
			return $this->wp_error_to_rest_error( $result );
		}

		return new \WP_REST_Response(
			[
				'success'     => true,
				'device_name' => $result,
			],
			200
		);
	}

	/**
	 * Handle GET /credentials.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_REST_Request $request The REST request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function handle_list_credentials( \WP_REST_Request $request ) {
		$rate = $this->enforce_bucket( 'manage', 3 );
		if ( is_wp_error( $rate ) ) {
			return $rate;
		}

		$user_id = $this->resolve_manage_user_id( $request );
		if ( is_wp_error( $user_id ) ) {
			return $user_id;
		}

		$credentials = $this->auth->get_user_credentials( $user_id );
		$max         = (int) authentry_get( 'max_passkeys', 5 );

		// Strip sensitive data before returning.
		$safe = array_map(
			function ( $row ) {
				return [
					'id'              => (int) $row['id'],
					'device_name'     => (string) $row['device_name'],
					'aaguid'          => (string) $row['aaguid'],
					'created_at'      => (string) $row['created_at'],
					'last_used_at'    => (string) $row['last_used_at'],
					'transports'      => '' === (string) $row['transports'] ? [] : explode( ',', (string) $row['transports'] ),
					'backup_eligible' => (bool) (int) $row['backup_eligible'],
					'synced'          => (bool) (int) $row['backup_state'],
					'attachment'      => (string) $row['authenticator_attachment'],
				];
			},
			$credentials
		);

		return new \WP_REST_Response(
			[
				'credentials' => $safe,
				'count'       => count( $safe ),
				'max'         => $max,
			],
			200
		);
	}

	// =========================================================================
	// HELPERS
	// =========================================================================

	/**
	 * Verify the WordPress REST nonce from the request.
	 *
	 * Accepts the nonce from the X-WP-Nonce header (standard WP REST)
	 * or from a 'nonce' body parameter.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_REST_Request $request The REST request.
	 * @return true|\WP_Error            True on valid nonce, WP_Error on failure.
	 */
	private function verify_nonce_required( \WP_REST_Request $request ) {
		$nonce = $request->get_header( 'X-WP-Nonce' );
		if ( empty( $nonce ) ) {
			$nonce = sanitize_text_field( $request->get_param( 'nonce' ) ?? '' );
		}

		if ( empty( $nonce ) || false === wp_verify_nonce( $nonce, 'wp_rest' ) ) {
			return new \WP_Error(
				'invalid_nonce',
				__( 'Security check failed. Please refresh the page.', 'authentry' ),
				[ 'status' => 403 ]
			);
		}

		return true;
	}

	/**
	 * Optional REST nonce check for anonymous routes (auth login still accepts cookie-only clients).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_REST_Request $request The REST request.
	 * @return true|\WP_Error            True on valid or missing nonce, WP_Error when invalid.
	 */
	private function verify_nonce( \WP_REST_Request $request ) {
		$nonce = $request->get_header( 'X-WP-Nonce' );
		if ( empty( $nonce ) ) {
			$nonce = sanitize_text_field( $request->get_param( 'nonce' ) ?? '' );
		}

		if ( empty( $nonce ) ) {
			return true;
		}

		if ( false === wp_verify_nonce( $nonce, 'wp_rest' ) ) {
			return new \WP_Error(
				'invalid_nonce',
				__( 'Security check failed. Please refresh the page.', 'authentry' ),
				[ 'status' => 403 ]
			);
		}

		return true;
	}

	/**
	 * Resolve the user ID for credential management, enforcing capability checks.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_REST_Request $request REST request (may include user_id).
	 * @return int|\WP_Error             Target user ID or error.
	 */
	private function resolve_manage_user_id( \WP_REST_Request $request ) {
		$current = get_current_user_id();
		$param   = absint( $request->get_param( 'user_id' ) );

		if ( $param <= 0 || $param === $current ) {
			return $current;
		}

		if ( ! current_user_can( 'edit_user', $param ) ) {
			return new \WP_Error(
				'forbidden',
				__( 'You are not allowed to manage this user\'s passkeys.', 'authentry' ),
				[ 'status' => 403 ]
			);
		}

		/**
		 * Filter whether the current user may manage another user's passkeys.
		 *
		 * @since 1.2.0
		 *
		 * @param bool $allowed Default: current_user_can( 'edit_users' ).
		 * @param int  $user_id Target user ID.
		 */
		$allowed = (bool) apply_filters(
			'authentry_can_manage_user_passkeys',
			current_user_can( 'edit_users' ),
			$param
		);

		if ( ! $allowed ) {
			return new \WP_Error(
				'forbidden',
				__( 'You are not allowed to manage this user\'s passkeys.', 'authentry' ),
				[ 'status' => 403 ]
			);
		}

		return $param;
	}

	/**
	 * Handle DELETE /credentials?user_id= (remove all passkeys for a user).
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_REST_Request $request The REST request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function handle_delete_all_credentials( \WP_REST_Request $request ) {
		$rate = $this->enforce_bucket( 'manage', 3 );
		if ( is_wp_error( $rate ) ) {
			return $rate;
		}

		$nonce_check = $this->verify_nonce_required( $request );
		if ( is_wp_error( $nonce_check ) ) {
			return $nonce_check;
		}

		$user_id = $this->resolve_manage_user_id( $request );
		if ( is_wp_error( $user_id ) ) {
			return $user_id;
		}

		// Only allow bulk delete when managing another user (or explicitly self via param).
		if ( $user_id === get_current_user_id() && absint( $request->get_param( 'user_id' ) ) <= 0 ) {
			return new \WP_Error(
				'missing_user_id',
				__( 'user_id is required to remove all passkeys.', 'authentry' ),
				[ 'status' => 400 ]
			);
		}

		$result = $this->auth->delete_all_credentials_for_user( $user_id );
		if ( is_wp_error( $result ) ) {
			return $this->wp_error_to_rest_error( $result );
		}

		return new \WP_REST_Response(
			[
				'success' => true,
				'deleted' => (int) $result,
			],
			200
		);
	}

	/**
	 * Enforce a rate-limit bucket and return a WP_Error when exceeded.
	 *
	 * Stores retry_after on the error data for {@see maybe_add_retry_after_header()}.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $bucket          Bucket name.
	 * @param  int    $max_multiplier  Multiplier for the configured max.
	 * @return true|\WP_Error
	 */
	private function enforce_bucket( string $bucket, int $max_multiplier = 1 ) {
		$result = $this->auth->enforce_rate_limit_bucket( $bucket, $max_multiplier );
		if ( true === $result ) {
			return true;
		}

		$retry = isset( $result['retry_after'] ) ? (int) $result['retry_after'] : 60;

		return new \WP_Error(
			'rate_limit_exceeded',
			__( 'Too many requests. Please wait a moment and try again.', 'authentry' ),
			[
				'status'      => 429,
				'retry_after' => $retry,
			]
		);
	}

	/**
	 * Add Retry-After header when a rate_limit_exceeded error is returned.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_HTTP_Response $response Response object.
	 * @param  \WP_REST_Server   $server   Server instance.
	 * @param  \WP_REST_Request  $request  Request object.
	 * @return \WP_HTTP_Response
	 */
	public function maybe_add_retry_after_header( $response, $server, $request ) {
		unset( $server, $request );

		if ( ! ( $response instanceof \WP_REST_Response ) ) {
			return $response;
		}

		$data = $response->get_data();
		if ( ! is_array( $data ) || ( $data['code'] ?? '' ) !== 'rate_limit_exceeded' ) {
			return $response;
		}

		$retry = 60;
		if ( isset( $data['data']['retry_after'] ) ) {
			$retry = max( 1, (int) $data['data']['retry_after'] );
		}

		$response->header( 'Retry-After', (string) $retry );

		return $response;
	}

	/**
	 * Map a WP_Error to a REST-ready error with an HTTP status.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_Error $error Source error.
	 * @return \WP_Error
	 */
	private function wp_error_to_rest_error( \WP_Error $error ): \WP_Error {
		$code = $error->get_error_code();

		$status_map = [
			'auth_unavailable'              => 400,
			'passkey_no_account'            => 400,
			'passkey_no_passkeys_for_user'  => 400,
			'passkey_username_mismatch'     => 400,
			'passkey_not_for_user'          => 400,
			'passkey_login_failed'          => 400,
			'invalid_user'                  => 400,
			'no_passkeys'                   => 400,
			'credential_not_found'          => 400,
			'not_found'             => 404,
			'forbidden'             => 403,
			'not_allowed'           => 403,
			'feature_disabled'      => 403,
			'invalid_nonce'         => 403,
			'invalid_challenge'     => 400,
			'challenge_mismatch'    => 400,
			'origin_mismatch'       => 400,
			'invalid_type'          => 400,
			'invalid_client_data'   => 400,
			'invalid_attestation'   => 400,
			'invalid_auth_data'     => 400,
			'invalid_public_key'    => 400,
			'invalid_credential'    => 400,
			'invalid_backup_flags'  => 400,
			'missing_credential_id' => 400,
			'missing_username'      => 400,
			'duplicate_credential'  => 409,
			'max_passkeys_reached'  => 422,
			'signature_invalid'     => 401,
			'replay_attack'         => 401,
			'login_blocked'         => 403,
			'uv_required'           => 400,
			'unsupported_algorithm' => 400,
			'rate_limit_exceeded'   => 429,
			'db_error'              => 500,
			'rng_failure'           => 500,
			'registration_failed'   => 500,
			'auth_failed'           => 500,
		];

		$status = $status_map[ $code ] ?? 400;
		$error->add_data( [ 'status' => $status ] );

		return $error;
	}
}