<?php
/**
 * Core WebAuthn authentication and registration logic.
 *
 * Handles challenge generation, registration verification, and
 * authentication verification following the WebAuthn specification.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */
defined( 'ABSPATH' ) || exit;

/**
 * WebAuthn authentication handler.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Auth {

	/**
	 * Set while {@see self::verify_authentication()} is completing a passkey login (skips password-first tracking).
	 *
	 * @since 1.0.0
	 * @var bool
	 */
	private static bool $passkey_login_in_progress = false;

	/**
	 * CBOR decoder instance.
	 *
	 * @since 1.0.0
	 * @var   Authentry_CBOR
	 */
	private Authentry_CBOR $cbor;

	/**
	 * Crypto verifier instance.
	 *
	 * @since 1.0.0
	 * @var   Authentry_Crypto
	 */
	private Authentry_Crypto $crypto;

	/**
	 * Constructor.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  Authentry_CBOR   $cbor   CBOR decoder.
	 * @param  Authentry_Crypto $crypto Crypto verifier.
	 */
	public function __construct( Authentry_CBOR $cbor, Authentry_Crypto $crypto ) {
		$this->cbor   = $cbor;
		$this->crypto = $crypto;
	}

	/**
	 * Case-sensitive substring check compatible with PHP 7.4 and newer.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $haystack String to search.
	 * @param  string $needle   Substring to locate.
	 * @return bool             True when $needle appears in $haystack.
	 */
	private function string_contains( string $haystack, string $needle ): bool {
		return '' !== $needle && false !== strpos( $haystack, $needle );
	}

	// =========================================================================
	// REGISTRATION
	// =========================================================================

	/**
	 * Generate a registration challenge for a given user.
	 *
	 * Stores the challenge in a transient keyed by a random session token.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int $user_id The WordPress user ID.
	 * @return array|\WP_Error { challenge, session_token, rp_id, rp_name, timeout, user } or WP_Error.
	 */
	public function generate_registration_challenge( int $user_id ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return new \WP_Error( 'invalid_user', __( 'Invalid user.', 'authentry' ) );
		}

		// Check if user has reached max passkeys limit.
		$max     = (int) authentry_get( 'max_passkeys', 5 );
		$current = $this->count_user_credentials( $user_id );
		if ( $current >= $max ) {
			return new \WP_Error(
				'max_passkeys_reached',
				sprintf(
					/* translators: %d: maximum number of passkeys */
					__( 'You have reached the maximum of %d passkeys.', 'authentry' ),
					$max
				)
			);
		}

		try {
			$challenge_bytes = random_bytes( 32 );
		} catch ( \Exception $e ) {
			authentry_log( 'Failed to generate random bytes', [ 'error' => $e->getMessage() ] );
			return new \WP_Error( 'rng_failure', __( 'Could not generate a secure challenge.', 'authentry' ) );
		}

		$session_token = $this->generate_session_token();
		$expiry        = (int) authentry_get( 'challenge_expiry', 300 );
		$uv            = $this->get_user_verification_setting();

		// Store base64-encoded challenge so the options table never holds arbitrary binary (UTF-8 / serialisation safe).
		set_transient(
			'authentry_challenge_' . $session_token,
			[
				'challenge'   => base64_encode( $challenge_bytes ),
				'purpose'     => 'register',
				'uv_required' => ( 'required' === $uv ),
			],
			$expiry
		);

		$rp_id   = authentry_get( 'rp_id', authentry_get_rp_id() );
		$rp_name = authentry_get( 'rp_name', get_bloginfo( 'name' ) );

		$user_handle = $this->get_registration_user_handle_for_user( $user_id );

		// Exclude existing credentials so the same authenticator cannot register twice.
		$exclude = [];
		foreach ( $this->get_user_credentials( $user_id ) as $cred_row ) {
			$entry = [
				'id'   => (string) $cred_row['credential_id'],
				'type' => 'public-key',
			];

			$stored_transports = $this->sanitize_transports( explode( ',', (string) ( $cred_row['transports'] ?? '' ) ) );
			if ( ! empty( $stored_transports ) ) {
				$entry['transports'] = $stored_transports;
			}

			$exclude[] = $entry;
		}

		$options = [
			'challenge'     => $this->base64url_encode( $challenge_bytes ),
			'session_token' => $session_token,
			'rp_id'         => sanitize_text_field( $rp_id ),
			'rp_name'       => sanitize_text_field( $rp_name ),
			'timeout'       => $expiry * 1000,
			'user'          => [
				'id'          => $user_handle['id'],
				'name'        => $user->user_login,
				'displayName' => $user->display_name,
			],
			'pubKeyCredParams' => [
				[ 'type' => 'public-key', 'alg' => -7 ],
				[ 'type' => 'public-key', 'alg' => -257 ],
			],
			'authenticatorSelection' => [
				'residentKey'        => 'preferred',
				'requireResidentKey' => false,
				'userVerification'   => $uv,
			],
			'attestation'        => 'none',
			'excludeCredentials' => $exclude,
			'userVerification'   => $uv,
		];

		if ( ! empty( $user_handle['user_id_encoding'] ) ) {
			$options['user_id_encoding'] = $user_handle['user_id_encoding'];
		}

		/**
		 * Filter the credential creation options before returning.
		 *
		 * @since 1.0.0
		 *
		 * @param array $options The creation options array.
		 * @param int   $user_id The user ID.
		 */
		return apply_filters( 'authentry_creation_options', $options, $user_id );
	}

	/**
	 * Build a WebAuthn registration challenge for wp-login.php signup (no WordPress user yet).
	 *
	 * Uses a random WebAuthn user handle and the same challenge transient format as
	 * {@see self::generate_registration_challenge()} so {@see self::verify_registration()} can run
	 * after {@see do_action( 'user_register' )} with the real user ID.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $provisional_login        Sanitized login hint for WebAuthn display (may differ from final login).
	 * @param  string $provisional_display_name Display name hint for the authenticator.
	 * @return array|\WP_Error                   Creation options for the browser or WP_Error.
	 */
	public function generate_signup_registration_challenge( string $provisional_login, string $provisional_display_name ) {
		// Normalise login for WebAuthn "name" field (not yet tied to a WP user row).
		$login = sanitize_user( $provisional_login, true );
		if ( '' === $login ) {
			$login = 'user';
		}

		// Human-readable label shown in the authenticator UI.
		$display = sanitize_text_field( $provisional_display_name );
		if ( '' === $display ) {
			$display = $login;
		}

		try {
			$challenge_bytes   = random_bytes( 32 );
			$user_handle_bytes = random_bytes( 32 );
		} catch ( \Exception $e ) {
			authentry_log( 'Failed to generate random bytes', [ 'error' => $e->getMessage() ] );
			return new \WP_Error( 'rng_failure', __( 'Could not generate a secure challenge.', 'authentry' ) );
		}

		$session_token = $this->generate_session_token();
		$expiry        = (int) authentry_get( 'challenge_expiry', 300 );
		$uv            = $this->get_user_verification_setting();

		// Signup challenges are tagged so they cannot be replayed on logged-in registration or auth flows.
		set_transient(
			'authentry_challenge_' . $session_token,
			[
				'challenge'   => base64_encode( $challenge_bytes ),
				'purpose'     => 'signup',
				'uv_required' => ( 'required' === $uv ),
				// Persisted to user meta after the account exists so login can match userHandle.
				'user_handle' => $this->base64url_encode( $user_handle_bytes ),
			],
			$expiry
		);

		$rp_id   = authentry_get( 'rp_id', authentry_get_rp_id() );
		$rp_name = authentry_get( 'rp_name', get_bloginfo( 'name' ) );

		// Public client expects user.id as base64url when user_id_encoding is "base64url" (see public JS).
		$options = [
			'challenge'        => $this->base64url_encode( $challenge_bytes ),
			'session_token'    => $session_token,
			'rp_id'            => sanitize_text_field( $rp_id ),
			'rp_name'          => sanitize_text_field( $rp_name ),
			'timeout'          => $expiry * 1000,
			'user_id_encoding' => 'base64url',
			'user'             => [
				'id'          => $this->base64url_encode( $user_handle_bytes ),
				'name'        => $login,
				'displayName' => $display,
			],
			'pubKeyCredParams' => [
				[ 'type' => 'public-key', 'alg' => -7 ],
				[ 'type' => 'public-key', 'alg' => -257 ],
			],
			'authenticatorSelection' => [
				'residentKey'        => 'preferred',
				'requireResidentKey' => false,
				'userVerification'   => $uv,
			],
			'attestation'        => 'none',
			'excludeCredentials' => [],
			'userVerification'   => $uv,
		];

		/**
		 * Filter signup (pre-account) WebAuthn creation options before returning.
		 *
		 * @since 1.0.0
		 *
		 * @param array $options Creation options for the signup form flow.
		 */
		return apply_filters( 'authentry_signup_creation_options', $options );
	}

	/**
	 * Reduce a list of authenticator transports to the known values, without duplicates.
	 *
	 * @since  1.3.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  mixed $transports Untrusted transports list.
	 * @return string[]          Known transport strings.
	 */
	private function sanitize_transports( $transports ): array {
		if ( ! is_array( $transports ) ) {
			return [];
		}

		$allowed = [ 'usb', 'nfc', 'ble', 'internal', 'hybrid', 'smart-card' ];
		$clean   = [];

		foreach ( $transports as $transport ) {
			if ( is_string( $transport ) && in_array( $transport, $allowed, true ) && ! in_array( $transport, $clean, true ) ) {
				$clean[] = $transport;
			}
		}

		return $clean;
	}

	/**
	 * Verify a registration response from the client.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int    $user_id       WordPress user ID.
	 * @param  array  $credential    PublicKeyCredential JSON from client.
	 * @param  string $session_token The session token identifying the challenge transient.
	 * @param  string $device_name   Human-readable device name.
	 * @return array|\WP_Error       { success, credential_id, device_name } or WP_Error.
	 */
	public function verify_registration( int $user_id, array $credential, string $session_token, string $device_name, string $expected_purpose = 'register' ) {
		try {
			// ----------------------------------------------------------------
			// 1. Decode and verify clientDataJSON.
			// ----------------------------------------------------------------
			$client_data_json_b64 = $credential['response']['clientDataJSON'] ?? '';
			$client_data_json     = $this->base64url_decode( $client_data_json_b64 );

			if ( false === $client_data_json ) {
				return new \WP_Error( 'invalid_client_data', __( 'Invalid clientDataJSON encoding.', 'authentry' ) );
			}

			$client_data = json_decode( $client_data_json, true );
			if ( ! is_array( $client_data ) ) {
				return new \WP_Error( 'invalid_client_data', __( 'clientDataJSON is not valid JSON.', 'authentry' ) );
			}

			// Verify type.
			if ( ( $client_data['type'] ?? '' ) !== 'webauthn.create' ) {
				return new \WP_Error( 'invalid_type', __( 'Invalid credential type.', 'authentry' ) );
			}

			// Verify origin.
			$origin_error = $this->verify_origin( $client_data['origin'] ?? '' );
			if ( is_wp_error( $origin_error ) ) {
				return $origin_error;
			}

			// Peek UV requirement before the challenge transient is consumed.
			$challenge_peek = get_transient( 'authentry_challenge_' . $this->sanitize_session_token( $session_token ) );
			$uv_required    = is_array( $challenge_peek ) && ! empty( $challenge_peek['uv_required'] );
			$signup_handle  = ( 'signup' === $expected_purpose && is_array( $challenge_peek ) && isset( $challenge_peek['user_handle'] ) )
				? (string) $challenge_peek['user_handle']
				: '';

			// Verify challenge.
			$received_challenge_b64 = $client_data['challenge'] ?? '';
			$challenge_error = $this->verify_challenge( $session_token, $received_challenge_b64, $expected_purpose );
			if ( is_wp_error( $challenge_error ) ) {
				return $challenge_error;
			}

			// ----------------------------------------------------------------
			// 2. Decode attestationObject (CBOR).
			// ----------------------------------------------------------------
			$attestation_object_b64 = $credential['response']['attestationObject'] ?? '';
			$attestation_object_raw = $this->base64url_decode( $attestation_object_b64 );

			if ( false === $attestation_object_raw ) {
				return new \WP_Error( 'invalid_attestation', __( 'Invalid attestationObject encoding.', 'authentry' ) );
			}

			$attestation_object = $this->cbor->decode( $attestation_object_raw );

			if ( ! is_array( $attestation_object ) || ! isset( $attestation_object['authData'] ) ) {
				return new \WP_Error( 'invalid_attestation', __( 'Invalid attestation object structure.', 'authentry' ) );
			}

			$auth_data = $attestation_object['authData'];
			if ( ! is_string( $auth_data ) ) {
				return new \WP_Error( 'invalid_auth_data', __( 'authData is not a binary string.', 'authentry' ) );
			}

			// ----------------------------------------------------------------
			// 3. Parse authData.
			// ----------------------------------------------------------------
			$parsed = $this->parse_auth_data( $auth_data );
			if ( is_wp_error( $parsed ) ) {
				return $parsed;
			}

			// ----------------------------------------------------------------
			// 4. Verify rpIdHash.
			// ----------------------------------------------------------------
			$rp_id               = authentry_get( 'rp_id', authentry_get_rp_id() );
			$expected_rp_id_hash = hash( 'sha256', $rp_id, true );

			if ( ! hash_equals( $expected_rp_id_hash, $parsed['rp_id_hash'] ) ) {
				return new \WP_Error( 'invalid_rp_id', __( 'RP ID hash mismatch.', 'authentry' ) );
			}

			// ----------------------------------------------------------------
			// 5. Verify UP flag (User Presence, bit 0).
			// ----------------------------------------------------------------
			if ( ! ( $parsed['flags'] & 0x01 ) ) {
				return new \WP_Error( 'up_flag_not_set', __( 'User Presence flag is not set.', 'authentry' ) );
			}

			// Enforce User Verification (bit 0x04) when the challenge required it.
			if ( $uv_required && ! ( $parsed['flags'] & 0x04 ) ) {
				return new \WP_Error(
					'uv_required',
					__( 'This sign-in requires a PIN, fingerprint or face check on your device.', 'authentry' )
				);
			}

			// ----------------------------------------------------------------
			// 6. Verify attested credential data is present (AT flag, bit 6).
			// ----------------------------------------------------------------
			if ( ! ( $parsed['flags'] & 0x40 ) ) {
				return new \WP_Error( 'at_flag_not_set', __( 'Attested credential data flag is not set.', 'authentry' ) );
			}

			// ----------------------------------------------------------------
			// 7. Check for duplicate credential_id.
			// ----------------------------------------------------------------
			global $wpdb;
			$credential_id_b64 = $this->base64url_encode( $parsed['credential_id'] );

			$existing = $wpdb->get_var(
				$wpdb->prepare(
					"SELECT id FROM {$wpdb->prefix}authentry_credentials WHERE credential_id = %s LIMIT 1",
					$credential_id_b64
				)
			);

			if ( $existing ) {
				return new \WP_Error( 'duplicate_credential', __( 'This passkey is already registered.', 'authentry' ) );
			}

			// ----------------------------------------------------------------
			// 8. Store credential in database.
			// ----------------------------------------------------------------
			$aaguid = $this->format_aaguid( $parsed['aaguid'] );
			// Persist raw COSE CBOR as base64 so EC2 x/y byte strings are never JSON/UTF-8 round-tripped.
			$public_key = base64_encode( $parsed['credential_public_key_cbor'] );

			$device_name = sanitize_text_field( $device_name );
			if ( empty( $device_name ) ) {
				$device_name = $this->default_device_name( $aaguid );
			}

			// Optional authenticator metadata (client input). Older cached JS sends none of it.
			$transports = implode( ',', $this->sanitize_transports( $credential['response']['transports'] ?? [] ) );
			$attachment = $credential['authenticatorAttachment'] ?? '';
			if ( ! in_array( $attachment, [ 'platform', 'cross-platform' ], true ) ) {
				$attachment = '';
			}

			$backup_eligible = (bool) ( $parsed['flags'] & 0x08 );
			$backup_state    = (bool) ( $parsed['flags'] & 0x10 );
			if ( $backup_state && ! $backup_eligible ) {
				return new \WP_Error( 'invalid_backup_flags', __( 'Invalid authenticator backup flags.', 'authentry' ) );
			}

			$inserted = $wpdb->insert(
				$wpdb->prefix . 'authentry_credentials',
				[
					'user_id'                  => $user_id,
					'credential_id'            => $credential_id_b64,
					'public_key'               => $public_key,
					'sign_count'               => $parsed['sign_count'],
					'device_name'              => $device_name,
					'aaguid'                   => $aaguid,
					'transports'               => $transports,
					'backup_eligible'          => (int) $backup_eligible,
					'backup_state'             => (int) $backup_state,
					'authenticator_attachment' => $attachment,
					'created_at'               => current_time( 'mysql', true ),
					'last_used_at'             => current_time( 'mysql', true ),
				],
				[ '%d', '%s', '%s', '%d', '%s', '%s', '%s', '%d', '%d', '%s', '%s', '%s' ]
			);

			if ( false === $inserted ) {
				authentry_log( 'DB insert failed', [ 'error' => $wpdb->last_error ] );
				return new \WP_Error( 'db_error', __( 'Failed to save passkey.', 'authentry' ) );
			}

			$credential_db_id = (int) $wpdb->insert_id;

			// Signup passkeys use a random handle chosen before the account existed: store it.
			if ( '' !== $signup_handle ) {
				$existing_handle = get_user_meta( $user_id, 'authentry_webauthn_user_handle', true );
				if ( ! is_string( $existing_handle ) || '' === $existing_handle ) {
					update_user_meta( $user_id, 'authentry_webauthn_user_handle', $signup_handle );
				}
			}

			// Keep developer-facing user meta in sync after a successful enrollment.
			self::sync_user_has_passkey_meta( $user_id );

			/**
			 * Fires after a passkey credential is stored successfully.
			 *
			 * @since 1.2.0
			 *
			 * @param int                  $credential_db_id New credential row ID.
			 * @param int                  $user_id          Owner user ID.
			 * @param array<string, mixed> $info             device_name, aaguid, context.
			 */
			do_action(
				'authentry_passkey_registered',
				$credential_db_id,
				$user_id,
				[
					'device_name' => $device_name,
					'aaguid'      => $aaguid,
					'context'     => ( 'signup' === $expected_purpose ) ? 'signup' : 'profile',
				]
			);

			return [
				'success'       => true,
				'credential_id' => $credential_id_b64,
				'device_name'   => $device_name,
			];

		} catch ( \Throwable $e ) {
			authentry_log( 'Registration error', [ 'error' => $e->getMessage() ] );
			return new \WP_Error(
				'registration_failed',
				__( 'Passkey registration failed. Please try again.', 'authentry' )
			);
		}
	}

	// =========================================================================
	// AUTHENTICATION
	// =========================================================================

	/**
	 * Generate an authentication challenge for username-based or usernameless login.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $username_or_email Optional username or email address.
	 * @return array|\WP_Error           { challenge, allowCredentials, session_token, timeout } or WP_Error.
	 */
	public function generate_auth_challenge( string $username_or_email = '' ) {
		// Determine whether discoverable-credential login is enabled.
		$usernameless_enabled = '1' === authentry_get( 'enable_usernameless_login', '1' );
		$detailed_errors      = '1' === authentry_get( 'detailed_login_errors', '0' );
		$username_or_email    = sanitize_text_field( $username_or_email );
		$is_usernameless      = '' === $username_or_email;
		$user                 = null;

		// Resolve the target user only when an explicit identifier is provided.
		if ( ! $is_usernameless ) {
			if ( is_email( $username_or_email ) ) {
				$user = get_user_by( 'email', sanitize_email( $username_or_email ) );
			} else {
				$user = get_user_by( 'login', sanitize_user( $username_or_email ) );
			}

			if ( ! $user ) {
				if ( $detailed_errors ) {
					return $this->passkey_login_hint_error(
						'no_account',
						$username_or_email,
						$usernameless_enabled,
						true
					);
				}
				// Anti-enumeration: identical challenge shape to a one-passkey account.
				return $this->generate_decoy_auth_challenge( $username_or_email );
			}
		} elseif ( ! $usernameless_enabled ) {
			return new \WP_Error( 'missing_username', __( 'Username or email is required.', 'authentry' ) );
		}

		// Retrieve credential IDs for explicit-user mode; usernameless mode intentionally sends none.
		global $wpdb;
		$credentials = [];
		if ( ! $is_usernameless ) {
			$credentials = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT credential_id FROM {$wpdb->prefix}authentry_credentials WHERE user_id = %d",
					$user->ID
				),
				ARRAY_A
			);
		}

		if ( ! $is_usernameless && empty( $credentials ) ) {
			if ( $detailed_errors ) {
				return $this->passkey_login_hint_error(
					'no_passkeys',
					$username_or_email,
					$usernameless_enabled,
					true
				);
			}
			return $this->generate_decoy_auth_challenge( $username_or_email );
		}

		return $this->build_auth_challenge_response(
			$user ? (int) $user->ID : 0,
			$is_usernameless,
			$is_usernameless ? '' : $username_or_email,
			$credentials,
			false
		);
	}

	/**
	 * Build a decoy authentication challenge that does not reveal account existence.
	 *
	 * Decoy allowCredentials always contains exactly one fake ID. Real accounts with
	 * many passkeys return more IDs; that difference is acceptable and intentional.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $identifier Username or email that was submitted.
	 * @return array|\WP_Error    Challenge options or RNG failure.
	 */
	private function generate_decoy_auth_challenge( string $identifier ) {
		$fake_id = $this->base64url_encode(
			substr( hash_hmac( 'sha256', strtolower( $identifier ), wp_salt( 'auth' ), true ), 0, 32 )
		);

		$credentials = [
			[
				'credential_id' => $fake_id,
			],
		];

		return $this->build_auth_challenge_response( 0, false, $identifier, $credentials, true );
	}

	/**
	 * Shared builder for real and decoy authentication challenges.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int     $user_id            Target user ID (0 for usernameless/decoy).
	 * @param  bool    $is_usernameless    Whether this is a usernameless challenge.
	 * @param  string  $identifier_entered Submitted identifier (may be empty).
	 * @param  array   $credentials        Rows with credential_id keys.
	 * @param  bool    $is_decoy           Whether this is an anti-enumeration decoy.
	 * @return array|\WP_Error
	 */
	private function build_auth_challenge_response(
		int $user_id,
		bool $is_usernameless,
		string $identifier_entered,
		array $credentials,
		bool $is_decoy
	) {
		try {
			$challenge_bytes = random_bytes( 32 );
		} catch ( \Exception $e ) {
			authentry_log( 'Failed to generate random bytes', [ 'error' => $e->getMessage() ] );
			return new \WP_Error( 'rng_failure', __( 'Could not generate a secure challenge.', 'authentry' ) );
		}

		$session_token = $this->generate_session_token();
		$expiry        = (int) authentry_get( 'challenge_expiry', 300 );
		$uv            = $this->get_user_verification_setting();

		$binding      = bin2hex( random_bytes( 16 ) );
		$binding_hash = hash( 'sha256', $binding );
		$this->store_login_binding_cookie( $session_token, $binding, $expiry );

		set_transient(
			'authentry_challenge_' . $session_token,
			[
				'challenge'          => base64_encode( $challenge_bytes ),
				'user_id'            => $user_id,
				'is_usernameless'    => $is_usernameless,
				'identifier_entered' => $identifier_entered,
				'binding_hash'       => $binding_hash,
				'decoy'              => $is_decoy,
				'uv_required'        => ( 'required' === $uv ),
			],
			$expiry
		);

		$rp_id = authentry_get( 'rp_id', authentry_get_rp_id() );

		$allow_credentials = [];
		if ( ! $is_usernameless ) {
			$allow_credentials = array_map(
				static function ( $row ) {
					return [
						'id'   => $row['credential_id'],
						'type' => 'public-key',
					];
				},
				$credentials
			);
		}

		$options = [
			'challenge'          => $this->base64url_encode( $challenge_bytes ),
			'allowCredentials'   => $allow_credentials,
			'session_token'      => $session_token,
			'timeout'            => $expiry * 1000,
			'rp_id'              => sanitize_text_field( $rp_id ),
			'user_id'            => $user_id,
			'usernameless'       => $is_usernameless,
			'userVerification'   => $uv,
		];

		/**
		 * Filter the credential request options before returning.
		 *
		 * @since 1.0.0
		 *
		 * @param array $options The request options array.
		 * @param int   $user_id The user ID, or 0 for usernameless/decoy mode.
		 */
		return apply_filters( 'authentry_request_options', $options, $user_id );
	}

	/**
	 * Verify an authentication response from the client and log the user in.
	 *
	 * Fires {@see 'authentry_login_failed'} once for any WP_Error result.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array  $credential    PublicKeyCredential JSON from client.
	 * @param  string $session_token Session token for challenge lookup.
	 * @param  bool   $remember      Whether to set a persistent auth cookie.
	 * @param  string $redirect_to   Optional same-site URL requested by the login button.
	 * @return array|\WP_Error       { success, redirect_url } or WP_Error.
	 */
	public function verify_authentication( array $credential, string $session_token, bool $remember = false, string $redirect_to = '' ) {
		$resolved_user_id = 0;
		$result           = $this->verify_authentication_attempt( $credential, $session_token, $remember, $resolved_user_id, $redirect_to );

		if ( is_wp_error( $result ) ) {
			/**
			 * Fires when a passkey login attempt fails.
			 *
			 * @since 1.2.0
			 *
			 * @param string               $reason_code Error code from the failure.
			 * @param int                  $user_id     Known user ID, or 0 when unknown.
			 * @param array<string, mixed> $context     Safe context (no secrets).
			 */
			do_action(
				'authentry_login_failed',
				$result->get_error_code(),
				$resolved_user_id,
				[
					'message' => $result->get_error_message(),
				]
			);
		}

		return $result;
	}

	/**
	 * Core passkey assertion verification and session creation.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array  $credential       PublicKeyCredential JSON from client.
	 * @param  string $session_token    Session token for challenge lookup.
	 * @param  bool   $remember         Whether to set a persistent auth cookie.
	 * @param  int    $resolved_user_id Set to the known user ID when available.
	 * @param  string $redirect_to      Optional requested redirect URL.
	 * @return array|\WP_Error          { success, redirect_url } or WP_Error.
	 */
	private function verify_authentication_attempt( array $credential, string $session_token, bool $remember, int &$resolved_user_id, string $redirect_to = '' ) {
		try {
			// ----------------------------------------------------------------
			// 1. Retrieve and validate challenge transient.
			// ----------------------------------------------------------------
			$session_token = $this->sanitize_session_token( $session_token );
			if ( '' === $session_token ) {
				return new \WP_Error( 'invalid_challenge', __( 'Challenge expired or invalid. Please try again.', 'authentry' ) );
			}

			$transient_key  = 'authentry_challenge_' . $session_token;
			$transient_data = get_transient( $transient_key );

			if ( false === $transient_data || ! is_array( $transient_data ) ) {
				return new \WP_Error( 'invalid_challenge', __( 'Challenge expired or invalid. Please try again.', 'authentry' ) );
			}

			// Require browser binding for challenges created with binding_hash (1.2.0+).
			// Pre-upgrade transients without the key are accepted until they expire naturally.
			if ( isset( $transient_data['binding_hash'] ) && is_string( $transient_data['binding_hash'] ) && '' !== $transient_data['binding_hash'] ) {
				if ( ! $this->verify_and_consume_login_binding( $session_token, $transient_data['binding_hash'] ) ) {
					delete_transient( $transient_key );
					return new \WP_Error( 'invalid_challenge', __( 'Challenge expired or invalid. Please try again.', 'authentry' ) );
				}
			}

			// Delete transient immediately — single use only.
			delete_transient( $transient_key );

			$challenge_bytes = $this->normalize_challenge_from_transient_value( $transient_data );
			if ( false === $challenge_bytes ) {
				return new \WP_Error( 'invalid_challenge', __( 'Challenge expired or invalid. Please try again.', 'authentry' ) );
			}

			$user_id                = isset( $transient_data['user_id'] ) ? (int) $transient_data['user_id'] : 0;
			$resolved_user_id       = $user_id;
			$challenge_usernameless = ! empty( $transient_data['is_usernameless'] );
			$identifier_entered   = isset( $transient_data['identifier_entered'] )
				? sanitize_text_field( (string) $transient_data['identifier_entered'] )
				: '';
			$usernameless_enabled = '1' === authentry_get( 'enable_usernameless_login', '1' );
			$username_was_entered = ! $challenge_usernameless && '' !== $identifier_entered;
			$detailed_errors      = '1' === authentry_get( 'detailed_login_errors', '0' );
			$is_decoy_challenge   = ! empty( $transient_data['decoy'] );
			$uv_required          = ! empty( $transient_data['uv_required'] );

			// Decoy challenges never authenticate; return the generic failure.
			if ( $is_decoy_challenge ) {
				return $this->generic_passkey_login_failed_error();
			}

			// ----------------------------------------------------------------
			// 2. Decode and verify clientDataJSON.
			// ----------------------------------------------------------------
			$client_data_json_b64 = $credential['response']['clientDataJSON'] ?? '';
			$client_data_json     = $this->base64url_decode( $client_data_json_b64 );

			if ( false === $client_data_json ) {
				return new \WP_Error( 'invalid_client_data', __( 'Invalid clientDataJSON encoding.', 'authentry' ) );
			}

			$client_data = json_decode( $client_data_json, true );
			if ( ! is_array( $client_data ) ) {
				return new \WP_Error( 'invalid_client_data', __( 'clientDataJSON is not valid JSON.', 'authentry' ) );
			}

			// Verify type.
			if ( ( $client_data['type'] ?? '' ) !== 'webauthn.get' ) {
				return new \WP_Error( 'invalid_type', __( 'Invalid credential type.', 'authentry' ) );
			}

			// Verify origin.
			$origin_error = $this->verify_origin( $client_data['origin'] ?? '' );
			if ( is_wp_error( $origin_error ) ) {
				return $origin_error;
			}

			// Verify challenge byte-for-byte.
			$received_challenge_b64 = $client_data['challenge'] ?? '';
			$received_challenge     = $this->base64url_decode( $received_challenge_b64 );

			if ( false === $received_challenge ) {
				return new \WP_Error( 'invalid_challenge', __( 'Challenge is not valid base64url.', 'authentry' ) );
			}

			if ( ! hash_equals( $challenge_bytes, $received_challenge ) ) {
				return new \WP_Error( 'challenge_mismatch', __( 'Challenge mismatch.', 'authentry' ) );
			}

			// ----------------------------------------------------------------
			// 3. Look up credential in database.
			// ----------------------------------------------------------------
			$credential_id_b64 = $credential['id'] ?? '';
			if ( empty( $credential_id_b64 ) ) {
				return new \WP_Error( 'missing_credential_id', __( 'Credential ID is missing.', 'authentry' ) );
			}

			global $wpdb;
			$credential_id_b64 = sanitize_text_field( $credential_id_b64 );
			if ( $user_id > 0 ) {
				$row = $wpdb->get_row(
					$wpdb->prepare(
						"SELECT * FROM {$wpdb->prefix}authentry_credentials WHERE credential_id = %s AND user_id = %d LIMIT 1",
						$credential_id_b64,
						$user_id
					),
					ARRAY_A
				);
			} else {
				// Usernameless mode resolves account ownership from credential ID after challenge checks pass.
				$row = $wpdb->get_row(
					$wpdb->prepare(
						"SELECT * FROM {$wpdb->prefix}authentry_credentials WHERE credential_id = %s LIMIT 1",
						$credential_id_b64
					),
					ARRAY_A
				);
			}

			if ( ! $row ) {
				if ( $user_id > 0 && $username_was_entered ) {
					$row_other = $wpdb->get_row(
						$wpdb->prepare(
							"SELECT user_id FROM {$wpdb->prefix}authentry_credentials WHERE credential_id = %s LIMIT 1",
							$credential_id_b64
						),
						ARRAY_A
					);

					if ( is_array( $row_other ) && (int) $row_other['user_id'] !== $user_id ) {
						if ( ! $detailed_errors ) {
							return $this->generic_passkey_login_failed_error();
						}
						return $this->passkey_login_hint_error(
							'passkey_mismatch',
							$identifier_entered,
							$usernameless_enabled,
							true
						);
					}
				}

				if ( $username_was_entered ) {
					if ( ! $detailed_errors ) {
						return $this->generic_passkey_login_failed_error();
					}
					return $this->passkey_login_hint_error(
						'passkey_not_for_user',
						$identifier_entered,
						$usernameless_enabled,
						true
					);
				}

				if ( ! $detailed_errors ) {
					return $this->generic_passkey_login_failed_error();
				}

				return new \WP_Error( 'credential_not_found', __( 'Passkey not found. It may have been removed.', 'authentry' ) );
			}

			// Trust credential ownership once DB lookup succeeds, including usernameless mode.
			$user_id          = (int) $row['user_id'];
			$resolved_user_id = $user_id;
			if ( $user_id <= 0 ) {
				return new \WP_Error( 'invalid_user', __( 'User not found.', 'authentry' ) );
			}

			// ----------------------------------------------------------------
			// 4. Decode authData.
			// ----------------------------------------------------------------
			$auth_data_b64 = $credential['response']['authenticatorData'] ?? '';
			$auth_data     = $this->base64url_decode( $auth_data_b64 );

			if ( false === $auth_data ) {
				return new \WP_Error( 'invalid_auth_data', __( 'Invalid authenticatorData encoding.', 'authentry' ) );
			}

			// ----------------------------------------------------------------
			// 5. Parse minimal authData fields (rpIdHash, flags, signCount).
			// ----------------------------------------------------------------
			if ( strlen( $auth_data ) < 37 ) {
				return new \WP_Error( 'invalid_auth_data', __( 'authenticatorData too short.', 'authentry' ) );
			}

			$rp_id_hash = substr( $auth_data, 0, 32 );
			$flags      = ord( $auth_data[32] );
			$sign_count = $this->read_uint32_be( $auth_data, 33 );

			// ----------------------------------------------------------------
			// 6. Verify rpIdHash.
			// ----------------------------------------------------------------
			$rp_id               = authentry_get( 'rp_id', authentry_get_rp_id() );
			$expected_rp_id_hash = hash( 'sha256', $rp_id, true );

			if ( ! hash_equals( $expected_rp_id_hash, $rp_id_hash ) ) {
				return new \WP_Error( 'invalid_rp_id', __( 'RP ID hash mismatch.', 'authentry' ) );
			}

			// ----------------------------------------------------------------
			// 7. Verify UP flag (bit 0).
			// ----------------------------------------------------------------
			if ( ! ( $flags & 0x01 ) ) {
				return new \WP_Error( 'up_flag_not_set', __( 'User Presence flag is not set.', 'authentry' ) );
			}

			// Enforce User Verification (bit 0x04) when the challenge required it.
			if ( $uv_required && ! ( $flags & 0x04 ) ) {
				return new \WP_Error(
					'uv_required',
					__( 'This sign-in requires a PIN, fingerprint or face check on your device.', 'authentry' )
				);
			}

			// ----------------------------------------------------------------
			// 8. Build verification data = authData || SHA-256(clientDataJSON).
			// ----------------------------------------------------------------
			$client_data_hash  = hash( 'sha256', $client_data_json, true );
			$verification_data = $auth_data . $client_data_hash;

			// ----------------------------------------------------------------
			// 9. Get signature.
			// ----------------------------------------------------------------
			$signature_b64 = $credential['response']['signature'] ?? '';
			$signature     = $this->base64url_decode( $signature_b64 );

			if ( false === $signature ) {
				return new \WP_Error( 'invalid_signature', __( 'Invalid signature encoding.', 'authentry' ) );
			}

			// ----------------------------------------------------------------
			// 10. Decode stored public key and verify signature.
			// ----------------------------------------------------------------
			$cose_key = $this->decode_stored_credential_public_key( (string) $row['public_key'] );
			if ( ! is_array( $cose_key ) ) {
				return new \WP_Error( 'invalid_public_key', __( 'Stored public key is malformed.', 'authentry' ) );
			}

			$alg      = (int) ( $cose_key['3'] ?? 0 );
			$verified = false;

			if ( -7 === $alg ) {
				// ES256.
				$verified = $this->crypto->verify_es256( $cose_key, $verification_data, $signature );
			} elseif ( -257 === $alg ) {
				// RS256.
				$verified = $this->crypto->verify_rs256( $cose_key, $verification_data, $signature );
			} else {
				return new \WP_Error( 'unsupported_algorithm', __( 'Unsupported signing algorithm.', 'authentry' ) );
			}

			if ( ! $verified ) {
				// Known credential owner: count toward lockout plugins.
				$sig_error = new \WP_Error( 'signature_invalid', __( 'Signature verification failed.', 'authentry' ) );
				$this->fire_login_failed_for_user_id( $user_id, $sig_error );
				return $sig_error;
			}

			// ----------------------------------------------------------------
			// 10b. WebAuthn §7.2 step 6: userHandle must match the credential owner.
			// Runs after the signature check so the "learn missing handle" path
			// below only ever trusts a cryptographically verified assertion.
			// ----------------------------------------------------------------
			$user_handle_b64 = $credential['response']['userHandle'] ?? '';
			if ( is_string( $user_handle_b64 ) && '' !== $user_handle_b64 ) {
				if ( ! $this->assertion_user_handle_matches( $user_id, $user_handle_b64 ) ) {
					return $this->generic_passkey_login_failed_error();
				}
			}

			// ----------------------------------------------------------------
			// 11. Verify sign count (replay protection).
			// ----------------------------------------------------------------
			$stored_sign_count = (int) $row['sign_count'];
			$new_sign_count    = (int) $sign_count;

			// If either counter is non-zero, the new value must be strictly greater.
			if ( $stored_sign_count > 0 || $new_sign_count > 0 ) {
				if ( $new_sign_count <= $stored_sign_count ) {
					authentry_log(
						'Sign count replay detected',
						[
							'stored'   => $stored_sign_count,
							'received' => $new_sign_count,
						]
					);
					$replay_error = new \WP_Error(
						'replay_attack',
						__( 'Authentication rejected: possible cloned authenticator detected.', 'authentry' )
					);
					$this->fire_login_failed_for_user_id( $user_id, $replay_error );
					return $replay_error;
				}
			}

			// ----------------------------------------------------------------
			// 12. Update sign_count, last_used_at and backup flags in DB.
			// ----------------------------------------------------------------
			// Counter update happens before policy checks: the assertion was valid
			// even when a lockout / approval plugin later refuses the login.
			$wpdb->update(
				$wpdb->prefix . 'authentry_credentials',
				[
					'sign_count'      => $new_sign_count,
					'last_used_at'    => current_time( 'mysql', true ),
					// Rows registered before 1.3.0 hold 0, so both backup flags are refreshed here.
					'backup_eligible' => ( $flags & 0x08 ) ? 1 : 0,
					'backup_state'    => ( $flags & 0x10 ) ? 1 : 0,
				],
				[ 'id' => (int) $row['id'] ],
				[ '%d', '%s', '%d', '%d' ],
				[ '%d' ]
			);

			// ----------------------------------------------------------------
			// 13. Policy checks, then log the user in.
			// ----------------------------------------------------------------
			$user = get_userdata( $user_id );
			if ( ! $user ) {
				return new \WP_Error( 'invalid_user', __( 'User not found.', 'authentry' ) );
			}

			// Mark passkey login before filters/actions so 2FA shims and password-first tracking can detect it.
			self::$passkey_login_in_progress = true;

			try {
				/**
				 * Fires immediately before passkey login runs authenticate / wp_login hooks.
				 *
				 * Used by {@see Authentry_Compat} to activate 2FA satisfaction shims.
				 *
				 * @since 1.2.0
				 *
				 * @param \WP_User $user User about to be logged in.
				 */
				do_action( 'authentry_before_passkey_login_hooks', $user );

				$policy = $this->run_login_policy_checks( $user );
				if ( is_wp_error( $policy ) ) {
					$this->fire_login_failed_for_user_id( $user_id, $policy );
					return $policy;
				}

				wp_set_auth_cookie( $user_id, $remember );
				do_action( 'wp_login', $user->user_login, $user );

				/**
				 * Fires after a successful passkey login (auth cookie set).
				 *
				 * @since 1.2.0
				 *
				 * @param \WP_User $user             Authenticated user.
				 * @param int      $credential_db_id Credential table row ID.
				 */
				do_action( 'authentry_login_success', $user, (int) $row['id'] );

				set_transient( 'authentry_passkey_login_' . $user_id, '1', MINUTE_IN_SECONDS );

				$redirect_url = authentry_get( 'redirect_url', home_url( '/' ) );
				if ( '' !== $redirect_to ) {
					// Off-site or invalid URLs fall back to the global setting (prevents open redirects).
					$redirect_url = authentry_safe_redirect_url( $redirect_to, (string) $redirect_url );
				}

				/**
				 * Filter the redirect URL after successful passkey login.
				 *
				 * @since 1.0.0
				 *
				 * @param string   $redirect_url The target URL.
				 * @param \WP_User $user         The logged-in user.
				 */
				$redirect_url = apply_filters( 'authentry_redirect_url', $redirect_url, $user );

				return [
					'success'      => true,
					'redirect_url' => authentry_safe_redirect_url( (string) $redirect_url ),
				];
			} finally {
				/**
				 * Fires after passkey login hooks complete (success or policy failure).
				 *
				 * Always runs so 2FA shims are removed even if a plugin calls exit
				 * inside wp_login (exit skips finally in PHP — shims are request-scoped).
				 *
				 * @since 1.2.0
				 *
				 * @param \WP_User $user User involved in the passkey login attempt.
				 */
				do_action( 'authentry_after_passkey_login_hooks', $user );
				self::$passkey_login_in_progress = false;
			}

		} catch ( \Throwable $e ) {
			self::$passkey_login_in_progress = false;
			authentry_log( 'Authentication error', [ 'error' => $e->getMessage() ] );
			return new \WP_Error(
				'auth_failed',
				__( 'Authentication failed. Please try again.', 'authentry' )
			);
		}
	}

	/**
	 * Run WordPress and Authentry login policy checks before setting the auth cookie.
	 *
	 * Honours multisite spam flags, optional `authenticate` / `wp_authenticate_user`
	 * filters (lockouts, approval plugins), and {@see 'authentry_authenticate_user'}.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_User $user Candidate user after a valid passkey assertion.
	 * @return true|\WP_Error True when login is allowed; WP_Error with code `login_blocked` otherwise.
	 */
	private function run_login_policy_checks( \WP_User $user ) {
		// Multisite: spam-marked users must never receive a session.
		if ( is_multisite() && is_user_spammy( $user ) ) {
			return $this->login_blocked_error(
				new \WP_Error(
					'account_disabled',
					__( 'Sign-in is not allowed for this account.', 'authentry' )
				)
			);
		}

		// Optional: run the core authenticate filter chain (lockouts, CAPTCHA, etc.).
		if ( '1' === authentry_get( 'run_authenticate_filter', '1' ) ) {
			/**
			 * Core authentication filter. Receives a WP_User so password callbacks pass through.
			 *
			 * @param \WP_User|null|\WP_Error $user     User object from passkey verification.
			 * @param string                 $username User login.
			 * @param string                 $password Empty; passkey already proved possession.
			 */
			$auth_result = apply_filters( 'authenticate', $user, $user->user_login, '' );

			if ( is_wp_error( $auth_result ) ) {
				return $this->login_blocked_error( $auth_result );
			}

			if ( ! $auth_result instanceof \WP_User || (int) $auth_result->ID !== (int) $user->ID ) {
				return $this->login_blocked_error(
					new \WP_Error(
						'login_blocked',
						__( 'Sign-in is not allowed for this account.', 'authentry' )
					)
				);
			}

			$user = $auth_result;
		}

		// Core filter used by approval / lockout plugins (e.g. New User Approve, Limit Login Attempts).
		$user_result = apply_filters( 'wp_authenticate_user', $user, '' );

		if ( is_wp_error( $user_result ) ) {
			return $this->login_blocked_error( $user_result );
		}

		if ( ! $user_result instanceof \WP_User || (int) $user_result->ID !== (int) $user->ID ) {
			return $this->login_blocked_error(
				new \WP_Error(
					'login_blocked',
					__( 'Sign-in is not allowed for this account.', 'authentry' )
				)
			);
		}

		$user = $user_result;

		/**
		 * Filter whether a user may complete a passkey login.
		 *
		 * Return a WP_Error to deny the login with a generic blocked response.
		 *
		 * @since 1.2.0
		 *
		 * @param \WP_User|\WP_Error $user User after core authentication filters.
		 */
		$custom = apply_filters( 'authentry_authenticate_user', $user );

		if ( is_wp_error( $custom ) ) {
			return $this->login_blocked_error( $custom );
		}

		if ( ! $custom instanceof \WP_User || (int) $custom->ID !== (int) $user->ID ) {
			return $this->login_blocked_error(
				new \WP_Error(
					'login_blocked',
					__( 'Sign-in is not allowed for this account.', 'authentry' )
				)
			);
		}

		return true;
	}

	/**
	 * Normalize a third-party denial into a generic `login_blocked` REST-safe error.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_Error $source Original error from a filter or policy check.
	 * @return \WP_Error         Always uses code `login_blocked` and a plain-text message.
	 */
	private function login_blocked_error( \WP_Error $source ): \WP_Error {
		$message = $this->safe_wp_error_message( $source );

		if ( '' === $message ) {
			$message = __( 'Sign-in is not allowed for this account.', 'authentry' );
		}

		return new \WP_Error( 'login_blocked', $message );
	}

	/**
	 * Extract a plain-text message from a WP_Error (strip tags; reject HTML-heavy strings).
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_Error $error Source error.
	 * @return string           Safe plain message, or empty when unsuitable for JSON.
	 */
	private function safe_wp_error_message( \WP_Error $error ): string {
		$raw = $error->get_error_message();

		if ( ! is_string( $raw ) || '' === $raw ) {
			return '';
		}

		// Drop tags; if the result is empty the original was markup-only (unsafe for JSON clients).
		$plain = trim( wp_strip_all_tags( $raw ) );

		return $plain;
	}

	/**
	 * Fire {@see 'wp_login_failed'} for a known user so lockout plugins count the attempt.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int       $user_id WordPress user ID (must be > 0).
	 * @param  \WP_Error $error   Failure reason.
	 * @return void
	 */
	private function fire_login_failed_for_user_id( int $user_id, \WP_Error $error ): void {
		if ( $user_id <= 0 ) {
			return;
		}

		$user = get_userdata( $user_id );
		if ( ! $user instanceof \WP_User ) {
			return;
		}

		/**
		 * Standard WordPress failed-login action (second arg supported since WP 5.4).
		 *
		 * @param string   $user_login Username.
		 * @param \WP_Error $error     Error object.
		 */
		do_action( 'wp_login_failed', $user->user_login, $error );
	}

	// =========================================================================
	// CREDENTIAL MANAGEMENT
	// =========================================================================

	/**
	 * Get all credentials for a user.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int   $user_id WordPress user ID.
	 * @return array          Array of credential rows.
	 */
	public function get_user_credentials( int $user_id ): array {
		global $wpdb;

		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT id, credential_id, device_name, aaguid, transports, backup_eligible, backup_state, authenticator_attachment, created_at, last_used_at
				 FROM {$wpdb->prefix}authentry_credentials
				 WHERE user_id = %d
				 ORDER BY created_at DESC",
				$user_id
			),
			ARRAY_A
		);

		return $rows ?: [];
	}

	/**
	 * Count credentials registered for a user.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int $user_id WordPress user ID.
	 * @return int           Number of registered passkeys.
	 */
	public function count_user_credentials( int $user_id ): int {
		global $wpdb;

		return (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM {$wpdb->prefix}authentry_credentials WHERE user_id = %d",
				$user_id
			)
		);
	}

	/**
	 * Delete a credential by ID, verifying ownership.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int $credential_db_id The DB row ID of the credential.
	 * @param  int $user_id          The WordPress user ID (ownership check).
	 * @return bool|\WP_Error        True on success, WP_Error on failure.
	 */
	public function delete_credential( int $credential_db_id, int $user_id ) {
		global $wpdb;

		$row = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT id, user_id FROM {$wpdb->prefix}authentry_credentials WHERE id = %d LIMIT 1",
				$credential_db_id
			),
			ARRAY_A
		);

		if ( ! $row ) {
			return new \WP_Error( 'not_found', __( 'Passkey not found.', 'authentry' ) );
		}

		if ( (int) $row['user_id'] !== $user_id ) {
			return new \WP_Error( 'forbidden', __( 'You do not own this passkey.', 'authentry' ) );
		}

		$result = $wpdb->delete(
			$wpdb->prefix . 'authentry_credentials',
			[ 'id' => $credential_db_id, 'user_id' => $user_id ],
			[ '%d', '%d' ]
		);

		if ( false === $result ) {
			return new \WP_Error( 'db_error', __( 'Failed to delete passkey.', 'authentry' ) );
		}

		// Refresh cached passkey status when the last credential is removed.
		self::sync_user_has_passkey_meta( $user_id );

		$actor_id = get_current_user_id();

		/**
		 * Fires after a passkey credential is deleted.
		 *
		 * @since 1.2.0
		 *
		 * @param int $credential_db_id Deleted credential row ID.
		 * @param int $user_id          Owner user ID.
		 * @param int $actor_id         User who performed the delete (0 if none).
		 */
		do_action( 'authentry_passkey_deleted', $credential_db_id, $user_id, $actor_id );

		return true;
	}

	/**
	 * Delete every passkey credential for a user.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int $user_id WordPress user ID whose passkeys should be removed.
	 * @return int|\WP_Error Number of rows deleted, or WP_Error on failure.
	 */
	public function delete_all_credentials_for_user( int $user_id ) {
		if ( $user_id <= 0 ) {
			return new \WP_Error( 'invalid_user', __( 'Invalid user.', 'authentry' ) );
		}

		global $wpdb;

		// Capture row IDs so lifecycle hooks can fire for each deleted credential.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$ids = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT id FROM {$wpdb->prefix}authentry_credentials WHERE user_id = %d",
				$user_id
			)
		);

		if ( ! is_array( $ids ) ) {
			$ids = [];
		}

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$deleted = $wpdb->delete(
			$wpdb->prefix . 'authentry_credentials',
			[ 'user_id' => $user_id ],
			[ '%d' ]
		);

		if ( false === $deleted ) {
			return new \WP_Error( 'db_error', __( 'Failed to delete passkeys.', 'authentry' ) );
		}

		self::sync_user_has_passkey_meta( $user_id );

		$actor_id = get_current_user_id();
		foreach ( $ids as $credential_db_id ) {
			/**
			 * Fires after a passkey credential is deleted.
			 *
			 * @since 1.2.0
			 *
			 * @param int $credential_db_id Deleted credential row ID.
			 * @param int $user_id          Owner user ID.
			 * @param int $actor_id         User who performed the delete (0 if none).
			 */
			do_action( 'authentry_passkey_deleted', (int) $credential_db_id, $user_id, $actor_id );
		}

		return (int) $deleted;
	}

	/**
	 * Whether a WordPress user has at least one stored passkey credential.
	 *
	 * @since  1.1.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int $user_id WordPress user ID.
	 * @return bool         True when one or more credentials exist for the user.
	 */
	public static function user_has_passkey( int $user_id ): bool {
		if ( $user_id <= 0 ) {
			return false;
		}

		global $wpdb;

		$count = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM {$wpdb->prefix}authentry_credentials WHERE user_id = %d",
				$user_id
			)
		);

		return $count > 0;
	}

	/**
	 * Sync {@see authentry_has_passkey} user meta and clear reminder dismissal when status changes.
	 *
	 * @since  1.1.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int $user_id WordPress user ID.
	 * @return void
	 */
	public static function sync_user_has_passkey_meta( int $user_id ): void {
		if ( $user_id <= 0 ) {
			return;
		}

		$has_passkey = self::user_has_passkey( $user_id );

		update_user_meta( $user_id, 'authentry_has_passkey', $has_passkey ? '1' : '0' );

		if ( $has_passkey ) {
			delete_user_meta( $user_id, 'authentry_passkey_reminder_dismissed' );
			delete_user_meta( $user_id, 'authentry_passkey_reminder_dismissed_at' );
		}
	}

	/**
	 * Rename a credential, verifying ownership.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int    $credential_db_id The DB row ID of the credential.
	 * @param  int    $user_id          The WordPress user ID.
	 * @param  string $new_name         The new device name.
	 * @return string|\WP_Error         The sanitized new name on success, WP_Error on failure.
	 */
	public function rename_credential( int $credential_db_id, int $user_id, string $new_name ) {
		global $wpdb;

		$row = $wpdb->get_row(
			$wpdb->prepare(
				"SELECT id, user_id FROM {$wpdb->prefix}authentry_credentials WHERE id = %d LIMIT 1",
				$credential_db_id
			),
			ARRAY_A
		);

		if ( ! $row ) {
			return new \WP_Error( 'not_found', __( 'Passkey not found.', 'authentry' ) );
		}

		if ( (int) $row['user_id'] !== $user_id ) {
			return new \WP_Error( 'forbidden', __( 'You do not own this passkey.', 'authentry' ) );
		}

		$sanitized_name = trim( sanitize_text_field( $new_name ) );
		if ( '' === $sanitized_name ) {
			return new \WP_Error( 'invalid_name', __( 'Passkey name cannot be empty.', 'authentry' ) );
		}

		// Cap display length so UI tables and DB VARCHAR stay tidy.
		if ( function_exists( 'mb_substr' ) ) {
			$sanitized_name = mb_substr( $sanitized_name, 0, 100 );
		} else {
			$sanitized_name = substr( $sanitized_name, 0, 100 );
		}

		$result = $wpdb->update(
			$wpdb->prefix . 'authentry_credentials',
			[ 'device_name' => $sanitized_name ],
			[ 'id' => $credential_db_id, 'user_id' => $user_id ],
			[ '%s' ],
			[ '%d', '%d' ]
		);

		if ( false === $result ) {
			return new \WP_Error( 'db_error', __( 'Failed to rename passkey.', 'authentry' ) );
		}

		$actor_id = get_current_user_id();

		/**
		 * Fires after a passkey is renamed successfully.
		 *
		 * @since 1.2.0
		 *
		 * @param int    $credential_db_id Credential row ID.
		 * @param int    $user_id          Owner user ID.
		 * @param string $new_name         Sanitized new device name.
		 * @param int    $actor_id         User who performed the rename (0 if none).
		 */
		do_action( 'authentry_passkey_renamed', $credential_db_id, $user_id, $sanitized_name, $actor_id );

		return $sanitized_name;
	}

	// =========================================================================
	// RATE LIMITING
	// =========================================================================

	/**
	 * Legacy rate-limit helper (bucket `legacy`). Prefer {@see Authentry_Rate_Limiter}.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $ip The client IP address.
	 * @return bool       True if allowed, false if rate limit exceeded.
	 */
	public function check_rate_limit( string $ip ): bool {
		$max    = (int) authentry_get( 'rate_limit_max', 10 );
		$window = (int) authentry_get( 'rate_limit_window', 60 );
		$limiter = new Authentry_Rate_Limiter();
		$result  = $limiter->hit( 'legacy', $ip, $max, $window );

		return ! empty( $result['allowed'] );
	}

	/**
	 * Enforce a named rate-limit bucket for the current client IP.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $bucket Bucket name (auth_challenge, auth_verify, register, manage).
	 * @param  int    $max_multiplier Multiplier applied to the configured max (manage uses 3).
	 * @return true|array{allowed:false,retry_after:int} True when allowed; array when limited.
	 */
	public function enforce_rate_limit_bucket( string $bucket, int $max_multiplier = 1 ) {
		$max    = max( 3, min( 100, (int) authentry_get( 'rate_limit_max', 10 ) ) );
		$window = max( 10, min( 3600, (int) authentry_get( 'rate_limit_window', 60 ) ) );
		$max    = max( 1, $max * max( 1, $max_multiplier ) );

		$limiter = new Authentry_Rate_Limiter();
		$result  = $limiter->hit( $bucket, $this->get_client_ip(), $max, $window );

		if ( ! empty( $result['allowed'] ) ) {
			return true;
		}

		return $result;
	}

	// =========================================================================
	// HELPERS
	// =========================================================================

	/**
	 * Parse the authenticator data (authData) binary structure.
	 *
	 * authData layout:
	 *   [0..31]   rpIdHash          (32 bytes)
	 *   [32]      flags             (1 byte)
	 *   [33..36]  signCount         (4 bytes, uint32 big-endian)
	 *   [37..52]  aaguid            (16 bytes, present if AT flag set)
	 *   [53..54]  credentialIdLen   (2 bytes, uint16 big-endian)
	 *   [55..]    credentialId      (credentialIdLen bytes)
	 *   [..]      credentialPublicKey (CBOR-encoded COSE key)
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $auth_data Raw authData binary.
	 * @return array|\WP_Error   Parsed fields or WP_Error on failure.
	 */
	private function parse_auth_data( string $auth_data ) {
		$len = strlen( $auth_data );

		if ( $len < 37 ) {
			return new \WP_Error( 'invalid_auth_data', __( 'authData too short.', 'authentry' ) );
		}

		$offset = 0;

		$rp_id_hash = substr( $auth_data, $offset, 32 );
		$offset    += 32;

		$flags  = ord( $auth_data[ $offset ] );
		$offset += 1;

		$sign_count = $this->read_uint32_be( $auth_data, $offset );
		$offset    += 4;

		// Attested credential data present only if AT flag (bit 6) is set.
		if ( ! ( $flags & 0x40 ) ) {
			return new \WP_Error( 'at_flag_not_set', __( 'No attested credential data in authData.', 'authentry' ) );
		}

		if ( $offset + 16 > $len ) {
			return new \WP_Error( 'invalid_auth_data', __( 'authData too short for AAGUID.', 'authentry' ) );
		}

		$aaguid  = substr( $auth_data, $offset, 16 );
		$offset += 16;

		if ( $offset + 2 > $len ) {
			return new \WP_Error( 'invalid_auth_data', __( 'authData too short for credentialIdLength.', 'authentry' ) );
		}

		$cred_id_len = ( ord( $auth_data[ $offset ] ) << 8 ) | ord( $auth_data[ $offset + 1 ] );
		$offset     += 2;

		if ( $offset + $cred_id_len > $len ) {
			return new \WP_Error( 'invalid_auth_data', __( 'authData too short for credentialId.', 'authentry' ) );
		}

		$credential_id  = substr( $auth_data, $offset, $cred_id_len );
		$offset        += $cred_id_len;

		// The remainder is the CBOR-encoded credential public key.
		if ( $offset >= $len ) {
			return new \WP_Error( 'invalid_auth_data', __( 'authData missing credentialPublicKey.', 'authentry' ) );
		}

		$cose_key_raw = substr( $auth_data, $offset );

		try {
			$cose_key = $this->cbor->decode( $cose_key_raw );
		} catch ( \Exception $e ) {
			authentry_log( 'COSE decode error', [ 'error' => $e->getMessage() ] );
			return new \WP_Error(
				'invalid_cose_key',
				__( 'Invalid public key data.', 'authentry' )
			);
		}

		if ( ! is_array( $cose_key ) ) {
			return new \WP_Error( 'invalid_cose_key', __( 'COSE key did not decode to a map.', 'authentry' ) );
		}

		return [
			'rp_id_hash'                   => $rp_id_hash,
			'flags'                        => $flags,
			'sign_count'                   => $sign_count,
			'aaguid'                       => $aaguid,
			'credential_id'                => $credential_id,
			'credential_public_key'      => $cose_key,
			'credential_public_key_cbor' => $cose_key_raw,
		];
	}

	/**
	 * Decode a credential public key from the database column.
	 *
	 * New values are base64-encoded raw COSE CBOR. Values beginning with `{` are treated as
	 * legacy JSON-encoded maps (binary coordinates may be unusable after that encoding).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string   $stored Column value from authentry_credentials.public_key.
	 * @return array|null       COSE key map, or null when decoding fails.
	 */
	private function decode_stored_credential_public_key( string $stored ): ?array {
		$stored = trim( $stored );
		if ( '' === $stored ) {
			return null;
		}
		if ( '{' === $stored[0] ) {
			$map = json_decode( $stored, true );
			return is_array( $map ) ? $map : null;
		}
		$cbor = base64_decode( $stored, true );
		if ( false === $cbor || '' === $cbor ) {
			return null;
		}
		try {
			$map = $this->cbor->decode( $cbor );
		} catch ( \Exception $e ) {
			return null;
		}
		return is_array( $map ) ? $map : null;
	}

	/**
	 * Read a 4-byte big-endian unsigned integer from a binary string.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $data   Binary data.
	 * @param  int    $offset Byte offset.
	 * @return int            The decoded uint32.
	 */
	private function read_uint32_be( string $data, int $offset ): int {
		return ( ord( $data[ $offset ] ) << 24 )
			 | ( ord( $data[ $offset + 1 ] ) << 16 )
			 | ( ord( $data[ $offset + 2 ] ) << 8 )
			 |   ord( $data[ $offset + 3 ] );
	}

	/**
	 * Normalise the session token used inside transient option keys.
	 *
	 * Tokens are 64 lowercase hex characters from {@see self::generate_session_token()}.
	 * Any other character is stripped so the lookup key always matches what was stored.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $session_token Raw token from the client or middleware.
	 * @return string                Exactly 64 hex chars, or empty string when invalid.
	 */
	private function sanitize_session_token( string $session_token ): string {
		$session_token = strtolower( trim( $session_token ) );
		$session_token = preg_replace( '/[^a-f0-9]/', '', $session_token );
		return 64 === strlen( $session_token ) ? $session_token : '';
	}

	/**
	 * Recover raw WebAuthn challenge bytes from a transient payload.
	 *
	 * New challenges are stored with {@see base64_encode()} so the database never holds
	 * arbitrary binary (UTF-8 / serialisation safe). Older rows may still hold exactly
	 * 32 raw bytes as a string.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  mixed $stored Value returned from {@see get_transient()} (string or array with a challenge key).
	 * @return string|false Exactly 32 challenge bytes, or false when unreadable.
	 */
	private function normalize_challenge_from_transient_value( $stored ) {
		$raw = '';
		if ( is_array( $stored ) ) {
			$candidate = $stored['challenge'] ?? null;
			$raw       = is_string( $candidate ) ? $candidate : '';
		} elseif ( is_string( $stored ) ) {
			$raw = $stored;
		}
		if ( '' === $raw ) {
			return false;
		}
		$decoded = base64_decode( $raw, true );
		if ( false !== $decoded && 32 === strlen( $decoded ) ) {
			return $decoded;
		}
		if ( 32 === strlen( $raw ) ) {
			return $raw;
		}
		return false;
	}

	/**
	 * Normalise a client-supplied session token for challenge lookup (REST, forms).
	 *
	 * Delegates to {@see self::sanitize_session_token()} so every entry point uses the same rules.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $session_token Raw token from the HTTP request.
	 * @return string                Exactly 64 hex characters, or empty string when invalid.
	 */
	public function sanitize_challenge_session_token( string $session_token ): string {
		return $this->sanitize_session_token( $session_token );
	}

	/**
	 * Verify that a received origin matches the configured site URL.
	 *
	 * Both sides are normalised: trailing slashes stripped, lowercased.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $received_origin The origin string from clientData.
	 * @return true|\WP_Error          True on success, WP_Error on mismatch.
	 */
	private function verify_origin( string $received_origin ) {
		$allowed = $this->get_allowed_origins();
		$received_origin_normalized = rtrim( strtolower( $received_origin ), '/' );

		foreach ( $allowed as $expected_origin ) {
			if ( hash_equals( $expected_origin, $received_origin_normalized ) ) {
				return true;
			}
		}

		authentry_log(
			'Origin mismatch',
			[
				'received' => $received_origin_normalized,
				'allowed'  => $allowed,
			]
		);

		return new \WP_Error( 'origin_mismatch', __( 'Origin mismatch.', 'authentry' ) );
	}

	/**
	 * Build the list of allowed WebAuthn origins from site_url and home_url.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return string[] Lowercase scheme://host[:port] origins.
	 */
	private function get_allowed_origins(): array {
		$origins = [];
		foreach ( [ get_site_url(), get_home_url() ] as $url ) {
			$parsed = wp_parse_url( (string) $url );
			if ( ! is_array( $parsed ) || empty( $parsed['scheme'] ) || empty( $parsed['host'] ) ) {
				continue;
			}
			$origin = strtolower( (string) $parsed['scheme'] ) . '://' . strtolower( (string) $parsed['host'] );
			if ( ! empty( $parsed['port'] ) ) {
				$origin .= ':' . (int) $parsed['port'];
			}
			$origins[ $origin ] = $origin;
		}

		$origins = array_values( $origins );

		/**
		 * Filter the allowed WebAuthn origins (exact match, lowercase).
		 *
		 * @since 1.2.0
		 *
		 * @param string[] $origins Allowed origins.
		 */
		$filtered = apply_filters( 'authentry_allowed_origins', $origins );

		return is_array( $filtered ) ? array_values( array_filter( array_map( 'strval', $filtered ) ) ) : $origins;
	}

	/**
	 * Whether an assertion userHandle matches the credential owner's known handles.
	 *
	 * Accepts the opaque meta handle or the legacy base64url of the numeric user ID string.
	 *
	 * Passkeys created through the signup form before 1.2.0 used a random handle that
	 * was never stored. When the owner has no stored handle yet, the first verified
	 * assertion's handle is saved (trust on first use). Callers must only invoke this
	 * after the assertion signature has been verified against the stored public key.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int    $user_id       Credential owner.
	 * @param  string $received_b64  Base64url userHandle from the client.
	 * @return bool
	 */
	private function assertion_user_handle_matches( int $user_id, string $received_b64 ): bool {
		// Legacy credentials: handle bytes are the ASCII user ID string.
		$legacy = $this->base64url_encode( (string) $user_id );
		if ( hash_equals( $legacy, $received_b64 ) ) {
			return true;
		}

		$opaque = get_user_meta( $user_id, 'authentry_webauthn_user_handle', true );
		if ( is_string( $opaque ) && '' !== $opaque ) {
			return hash_equals( $opaque, $received_b64 );
		}

		// No stored handle yet: learn it from this verified assertion (pre-1.2.0 signup passkeys).
		if ( 1 !== preg_match( '/^[A-Za-z0-9_-]{16,128}$/', $received_b64 ) ) {
			return false;
		}

		update_user_meta( $user_id, 'authentry_webauthn_user_handle', $received_b64 );
		authentry_log( 'Stored missing WebAuthn user handle from verified assertion', [ 'user_id' => $user_id ] );

		return true;
	}

	/**
	 * Verify a base64url-encoded challenge against the stored transient.
	 *
	 * Deletes the transient immediately after use (single-use enforcement).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $session_token          Session token identifying the transient.
	 * @param  string $received_challenge_b64 base64url-encoded challenge from clientData.
	 * @return true|\WP_Error                 True on success, WP_Error on failure.
	 */
	private function verify_challenge( string $session_token, string $received_challenge_b64, string $expected_purpose = '' ) {
		$session_token = $this->sanitize_session_token( $session_token );
		if ( '' === $session_token ) {
			return new \WP_Error( 'invalid_challenge', __( 'Challenge expired or not found. Please try again.', 'authentry' ) );
		}

		$transient_key = 'authentry_challenge_' . $session_token;
		$stored        = get_transient( $transient_key );

		// Delete immediately — single use.
		delete_transient( $transient_key );

		if ( false === $stored ) {
			return new \WP_Error( 'invalid_challenge', __( 'Challenge expired or not found. Please try again.', 'authentry' ) );
		}

		if ( '' !== $expected_purpose ) {
			$stored_purpose = '';
			if ( is_array( $stored ) && isset( $stored['purpose'] ) ) {
				$stored_purpose = (string) $stored['purpose'];
			}
			if ( $stored_purpose !== $expected_purpose ) {
				return new \WP_Error( 'invalid_challenge', __( 'Challenge expired or not found. Please try again.', 'authentry' ) );
			}
		}

		$stored_bytes = $this->normalize_challenge_from_transient_value( $stored );

		if ( false === $stored_bytes ) {
			return new \WP_Error( 'invalid_challenge', __( 'Stored challenge is empty.', 'authentry' ) );
		}

		$received_bytes = $this->base64url_decode( $received_challenge_b64 );

		if ( false === $received_bytes ) {
			return new \WP_Error( 'invalid_challenge', __( 'Challenge is not valid base64url.', 'authentry' ) );
		}

		if ( ! hash_equals( $stored_bytes, $received_bytes ) ) {
			return new \WP_Error( 'challenge_mismatch', __( 'Challenge mismatch.', 'authentry' ) );
		}

		return true;
	}

	/**
	 * Format a 16-byte raw AAGUID binary as a UUID string.
	 *
	 * Format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $aaguid Raw 16-byte binary AAGUID.
	 * @return string         UUID-formatted string, or empty string on invalid input.
	 */
	private function format_aaguid( string $aaguid ): string {
		if ( strlen( $aaguid ) !== 16 ) {
			return '';
		}

		$hex = bin2hex( $aaguid );

		return sprintf(
			'%s-%s-%s-%s-%s',
			substr( $hex, 0, 8 ),
			substr( $hex, 8, 4 ),
			substr( $hex, 12, 4 ),
			substr( $hex, 16, 4 ),
			substr( $hex, 20, 12 )
		);
	}

	/**
	 * Generate a cryptographically random session token.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return string 64-character hex token.
	 */
	private function generate_session_token(): string {
		return bin2hex( random_bytes( 32 ) );
	}

	/**
	 * Base64url-encode a binary string.
	 *
	 * Replaces + with -, / with _, and removes = padding.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $data Raw binary data.
	 * @return string       base64url-encoded string.
	 */
	public function base64url_encode( string $data ): string {
		return rtrim( strtr( base64_encode( $data ), '+/', '-_' ), '=' );
	}

	/**
	 * Base64url-decode a string into raw binary.
	 *
	 * Restores + and / from - and _, then adds = padding as needed.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $data base64url-encoded string.
	 * @return string|false Decoded binary string, or false on failure.
	 */
	public function base64url_decode( string $data ) {
		// Replace base64url characters with standard base64.
		$base64 = strtr( $data, '-_', '+/' );

		// Add padding.
		$remainder = strlen( $base64 ) % 4;
		if ( $remainder > 0 ) {
			$base64 .= str_repeat( '=', 4 - $remainder );
		}

		return base64_decode( $base64, true );
	}

	/**
	 * Get the current client IP address using the configured trust model.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return string The client IP address, or '0.0.0.0' as fallback.
	 */
	public function get_client_ip(): string {
		$remote = $this->sanitize_ip_value(
			isset( $_SERVER['REMOTE_ADDR'] ) ? wp_unslash( $_SERVER['REMOTE_ADDR'] ) : ''
		);
		$source = sanitize_key( (string) authentry_get( 'ip_source', 'remote_addr' ) );
		$ip     = $remote;

		if ( 'cloudflare' === $source ) {
			$cf = $this->sanitize_ip_value(
				isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ? wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) : ''
			);
			if ( '' !== $cf && '' !== $remote && self::ip_in_cidrs( $remote, $this->get_cloudflare_cidrs() ) ) {
				$ip = $cf;
			}
		} elseif ( 'x_forwarded_for' === $source ) {
			if ( '' !== $remote && self::ip_in_cidrs( $remote, $this->get_trusted_proxy_cidrs() ) ) {
				$xff = isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ? wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) : '';
				$ip  = $this->extract_client_from_xff( (string) $xff, $remote );
			}
		} elseif ( 'x_real_ip' === $source ) {
			if ( '' !== $remote && self::ip_in_cidrs( $remote, $this->get_trusted_proxy_cidrs() ) ) {
				$real = $this->sanitize_ip_value(
					isset( $_SERVER['HTTP_X_REAL_IP'] ) ? wp_unslash( $_SERVER['HTTP_X_REAL_IP'] ) : ''
				);
				if ( '' !== $real ) {
					$ip = $real;
				}
			}
		}

		if ( '' === $ip ) {
			$ip = '0.0.0.0';
		}

		/**
		 * Filter the resolved client IP address.
		 *
		 * @since 1.2.0
		 *
		 * @param string $ip Resolved IP.
		 */
		$filtered = apply_filters( 'authentry_client_ip', $ip );

		return is_string( $filtered ) && '' !== $filtered ? $filtered : $ip;
	}

	/**
	 * Whether an IP address falls inside any of the given CIDR ranges.
	 *
	 * Supports IPv4 and IPv6. Invalid IP or CIDR input returns false.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string   $ip    IP address to test.
	 * @param  string[] $cidrs CIDR strings (e.g. 192.0.2.0/24, 2001:db8::/32).
	 * @return bool
	 */
	public static function ip_in_cidrs( string $ip, array $cidrs ): bool {
		$ip_bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- invalid IP returns false.
		if ( false === $ip_bin ) {
			return false;
		}

		foreach ( $cidrs as $cidr ) {
			if ( ! is_string( $cidr ) || '' === $cidr ) {
				continue;
			}
			if ( self::ip_in_cidr( $ip_bin, $cidr ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Test a packed IP against a single CIDR string.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $ip_bin Packed IP from inet_pton.
	 * @param  string $cidr   CIDR notation.
	 * @return bool
	 */
	private static function ip_in_cidr( string $ip_bin, string $cidr ): bool {
		$parts = explode( '/', $cidr, 2 );
		if ( 2 !== count( $parts ) ) {
			return false;
		}

		$network = trim( $parts[0] );
		$prefix  = (int) $parts[1];
		$net_bin = @inet_pton( $network ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $net_bin || strlen( $net_bin ) !== strlen( $ip_bin ) ) {
			return false;
		}

		$max_bits = 4 === strlen( $ip_bin ) ? 32 : 128;
		if ( $prefix < 0 || $prefix > $max_bits ) {
			return false;
		}

		// Compare the first $prefix bits.
		$full_bytes = intdiv( $prefix, 8 );
		$remain     = $prefix % 8;

		if ( $full_bytes > 0 && substr( $ip_bin, 0, $full_bytes ) !== substr( $net_bin, 0, $full_bytes ) ) {
			return false;
		}

		if ( 0 === $remain ) {
			return true;
		}

		$mask = ( 0xFF << ( 8 - $remain ) ) & 0xFF;
		return ( ord( $ip_bin[ $full_bytes ] ) & $mask ) === ( ord( $net_bin[ $full_bytes ] ) & $mask );
	}

	/**
	 * Sanitize a raw IP string (single address only).
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  mixed $raw Raw header value.
	 * @return string     Valid IP or empty string.
	 */
	private function sanitize_ip_value( $raw ): string {
		if ( ! is_string( $raw ) || '' === $raw ) {
			return '';
		}
		$ip = trim( sanitize_text_field( $raw ) );
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
	}

	/**
	 * Walk X-Forwarded-For from the right, skipping trusted proxies.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $xff    Raw XFF header.
	 * @param  string $remote REMOTE_ADDR fallback.
	 * @return string         Client IP.
	 */
	private function extract_client_from_xff( string $xff, string $remote ): string {
		$parts = array_reverse( array_map( 'trim', explode( ',', $xff ) ) );
		$trust = $this->get_trusted_proxy_cidrs();

		foreach ( $parts as $candidate ) {
			$ip = $this->sanitize_ip_value( $candidate );
			if ( '' === $ip ) {
				continue;
			}
			if ( self::ip_in_cidrs( $ip, $trust ) ) {
				continue;
			}
			return $ip;
		}

		return $remote;
	}

	/**
	 * Trusted proxy CIDRs from the Advanced setting (one per line).
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return string[]
	 */
	private function get_trusted_proxy_cidrs(): array {
		$raw = (string) authentry_get( 'trusted_proxies', '' );
		$lines = preg_split( '/\r\n|\r|\n/', $raw );
		$cidrs = [];
		if ( ! is_array( $lines ) ) {
			return [];
		}
		foreach ( $lines as $line ) {
			$line = trim( sanitize_text_field( (string) $line ) );
			if ( '' === $line || 0 === strpos( $line, '#' ) ) {
				continue;
			}
			// Allow bare IPs by treating them as /32 or /128.
			if ( false === strpos( $line, '/' ) ) {
				if ( filter_var( $line, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
					$line .= '/32';
				} elseif ( filter_var( $line, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
					$line .= '/128';
				} else {
					continue;
				}
			}
			$cidrs[] = $line;
		}
		return $cidrs;
	}

	/**
	 * Cloudflare CIDR list from the bundled data file.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return string[]
	 */
	private function get_cloudflare_cidrs(): array {
		static $cidrs = null;
		if ( null !== $cidrs ) {
			return $cidrs;
		}
		$file = AUTHENTRY_PLUGIN_DIR . 'includes/data/cloudflare-ips.php';
		if ( file_exists( $file ) ) {
			require_once $file;
		}
		$cidrs = function_exists( 'authentry_get_cloudflare_ip_ranges' )
			? authentry_get_cloudflare_ip_ranges()
			: [];
		return $cidrs;
	}

	/**
	 * Automatic passkey name: the provider name when known, otherwise the device and browser.
	 *
	 * @since  1.3.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $aaguid Formatted AAGUID.
	 * @return string         Passkey name.
	 */
	private function default_device_name( string $aaguid ): string {
		$name = sanitize_text_field( Authentry_Authenticator_Catalog::get_name( $aaguid ) );

		return '' !== $name ? $name : $this->detect_device_name();
	}

	/**
	 * Detect a human-readable device name from the User-Agent header.
	 *
	 * Returns a sanitized, truncated string suitable for storage.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return string Detected device name, or 'My Device' as fallback.
	 */
	public function detect_device_name(): string {
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] )
			? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) )
			: '';

		if ( empty( $ua ) ) {
			return __( 'My Device', 'authentry' );
		}

		// Attempt to identify common platforms.
		$name = 'My Device';

		if ( $this->string_contains( $ua, 'iPhone' ) ) {
			$name = 'iPhone';
		} elseif ( $this->string_contains( $ua, 'iPad' ) ) {
			$name = 'iPad';
		} elseif ( $this->string_contains( $ua, 'Android' ) ) {
			$name = 'Android Device';
		} elseif ( $this->string_contains( $ua, 'Windows' ) ) {
			$name = 'Windows Device';
		} elseif ( $this->string_contains( $ua, 'Macintosh' ) || $this->string_contains( $ua, 'Mac OS X' ) ) {
			$name = 'Mac';
		} elseif ( $this->string_contains( $ua, 'Linux' ) ) {
			$name = 'Linux Device';
		}

		// Append browser hint.
		if ( $this->string_contains( $ua, 'Chrome' ) && ! $this->string_contains( $ua, 'Edg' ) ) {
			$name .= ' - Chrome';
		} elseif ( $this->string_contains( $ua, 'Firefox' ) ) {
			$name .= ' - Firefox';
		} elseif ( $this->string_contains( $ua, 'Safari' ) && ! $this->string_contains( $ua, 'Chrome' ) ) {
			$name .= ' - Safari';
		} elseif ( $this->string_contains( $ua, 'Edg' ) ) {
			$name .= ' - Edge';
		}

		// Truncate to fit DB column.
		return substr( $name, 0, 200 );
	}

	/**
	 * Check whether a given user is allowed to register passkeys
	 * based on their role and the plugin's allowed-roles setting.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int $user_id WordPress user ID.
	 * @return bool         True if the user may register passkeys.
	 */
	public function user_can_register_passkey( int $user_id ): bool {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return false;
		}

		$allowed_roles = authentry_get_allowed_roles();
		if ( empty( $allowed_roles ) ) {
			return false;
		}

		$role_allowed = false;
		foreach ( $user->roles as $role ) {
			if ( in_array( $role, $allowed_roles, true ) ) {
				$role_allowed = true;
				break;
			}
		}

		if ( ! $role_allowed ) {
			return false;
		}

		return $this->user_satisfies_password_first_requirement( $user_id );
	}

	/**
	 * Whether a passkey login is in progress (used to skip password-first tracking on {@see 'wp_login'}).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return bool True during passkey authentication cookie setup.
	 */
	public static function is_passkey_login_in_progress(): bool {
		return self::$passkey_login_in_progress;
	}

	/**
	 * Record that the user authenticated with a password (Security → password-first setting).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param int $user_id WordPress user ID.
	 * @return void
	 */
	public function mark_password_login_verified( int $user_id ): void {
		if ( $user_id <= 0 || ! authentry_is_password_first_required() ) {
			return;
		}

		update_user_meta( $user_id, 'authentry_password_login_verified', '1' );
	}

	/**
	 * Whether the user may enroll a passkey under the password-first security setting.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int $user_id WordPress user ID.
	 * @return bool         True when enrollment is allowed.
	 */
	public function user_satisfies_password_first_requirement( int $user_id ): bool {
		if ( ! authentry_is_password_first_required() ) {
			return true;
		}

		if ( $this->count_user_credentials( $user_id ) > 0 ) {
			return true;
		}

		return '1' === get_user_meta( $user_id, 'authentry_password_login_verified', true );
	}

	/**
	 * Effective WebAuthn userVerification setting (preferred|required).
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return string
	 */
	private function get_user_verification_setting(): string {
		$uv = sanitize_key( (string) authentry_get( 'user_verification', 'preferred' ) );
		return in_array( $uv, [ 'preferred', 'required' ], true ) ? $uv : 'preferred';
	}

	/**
	 * Cookie name for login challenge browser bindings.
	 *
	 * @since 1.2.0
	 * @var   string
	 */
	private const LOGIN_BINDING_COOKIE = 'authentry_login_binding';

	/**
	 * Maximum concurrent login challenge bindings kept in the cookie map.
	 *
	 * @since 1.2.0
	 * @var   int
	 */
	private const LOGIN_BINDING_MAX = 5;

	/**
	 * Store a login challenge binding in an HttpOnly cookie map.
	 *
	 * Cookie value is JSON `{ session_token: binding }`, capped at
	 * {@see self::LOGIN_BINDING_MAX} entries (oldest dropped).
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $session_token Challenge session token (hex).
	 * @param  string $binding       Raw binding secret (hex).
	 * @param  int    $expiry        Lifetime in seconds (matches challenge expiry).
	 * @return void
	 */
	private function store_login_binding_cookie( string $session_token, string $binding, int $expiry ): void {
		$map = $this->read_login_binding_map();

		// Drop existing entry for this token, then append as newest.
		unset( $map[ $session_token ] );
		$map[ $session_token ] = $binding;

		// Cap map size: remove oldest keys first (insertion order in PHP arrays).
		while ( count( $map ) > self::LOGIN_BINDING_MAX ) {
			reset( $map );
			$oldest = key( $map );
			unset( $map[ $oldest ] );
		}

		$this->write_login_binding_cookie( $map, $expiry );
	}

	/**
	 * Verify the browser binding for a session token and remove it from the cookie.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $session_token Challenge session token.
	 * @param  string $binding_hash  SHA-256 hex of the expected binding.
	 * @return bool                  True when the cookie entry matches.
	 */
	private function verify_and_consume_login_binding( string $session_token, string $binding_hash ): bool {
		$map = $this->read_login_binding_map();

		if ( ! isset( $map[ $session_token ] ) || ! is_string( $map[ $session_token ] ) || '' === $map[ $session_token ] ) {
			return false;
		}

		$binding = $map[ $session_token ];
		$ok      = hash_equals( $binding_hash, hash( 'sha256', $binding ) );

		// Always consume the entry (success or mismatch) to prevent reuse.
		unset( $map[ $session_token ] );
		$expiry = (int) authentry_get( 'challenge_expiry', 300 );
		$this->write_login_binding_cookie( $map, $expiry );

		return $ok;
	}

	/**
	 * Read and validate the login binding cookie map.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return array<string, string> Token => binding pairs.
	 */
	private function read_login_binding_map(): array {
		if ( empty( $_COOKIE[ self::LOGIN_BINDING_COOKIE ] ) || ! is_string( $_COOKIE[ self::LOGIN_BINDING_COOKIE ] ) ) {
			return [];
		}

		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- validated via regex below.
		$raw = wp_unslash( $_COOKIE[ self::LOGIN_BINDING_COOKIE ] );
		$decoded = json_decode( $raw, true );

		if ( ! is_array( $decoded ) ) {
			return [];
		}

		$map = [];
		foreach ( $decoded as $token => $binding ) {
			if ( ! is_string( $token ) || ! is_string( $binding ) ) {
				continue;
			}
			// Session tokens are 64 hex chars; bindings are 32 hex chars.
			if ( ! preg_match( '/^[a-f0-9]{64}$/', $token ) || ! preg_match( '/^[a-f0-9]{32}$/', $binding ) ) {
				continue;
			}
			$map[ $token ] = $binding;
		}

		return $map;
	}

	/**
	 * Write the login binding cookie (or clear it when the map is empty).
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array<string, string> $map    Token => binding pairs.
	 * @param  int                   $expiry Lifetime in seconds from now.
	 * @return void
	 */
	private function write_login_binding_cookie( array $map, int $expiry ): void {
		$path   = ( defined( 'COOKIEPATH' ) && is_string( COOKIEPATH ) && '' !== COOKIEPATH ) ? COOKIEPATH : '/';
		$domain = ( defined( 'COOKIE_DOMAIN' ) && is_string( COOKIE_DOMAIN ) ) ? COOKIE_DOMAIN : '';
		$secure = is_ssl();

		if ( empty( $map ) ) {
			// Expire the cookie immediately.
			setcookie(
				self::LOGIN_BINDING_COOKIE,
				'',
				[
					'expires'  => time() - YEAR_IN_SECONDS,
					'path'     => $path,
					'domain'   => $domain,
					'secure'   => $secure,
					'httponly' => true,
					'samesite' => 'Strict',
				]
			);
			unset( $_COOKIE[ self::LOGIN_BINDING_COOKIE ] );
			return;
		}

		$value = wp_json_encode( $map );
		if ( ! is_string( $value ) || '' === $value ) {
			return;
		}

		setcookie(
			self::LOGIN_BINDING_COOKIE,
			$value,
			[
				'expires'  => time() + max( 1, $expiry ),
				'path'     => $path,
				'domain'   => $domain,
				'secure'   => $secure,
				'httponly' => true,
				'samesite' => 'Strict',
			]
		);

		// Keep the in-request cookie map in sync for same-request verify edge cases.
		$_COOKIE[ self::LOGIN_BINDING_COOKIE ] = $value;
	}

	/**
	 * Generic auth challenge error when no username was submitted (limits enumeration).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return \WP_Error
	 */
	private function auth_challenge_unavailable_error(): \WP_Error {
		return new \WP_Error(
			'auth_unavailable',
			__( 'Unable to sign in with a passkey for those credentials. Try another sign-in method or contact the site administrator.', 'authentry' )
		);
	}

	/**
	 * Build a clear passkey login error when the visitor entered a username or email.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $reason                 One of: no_account, no_passkeys, passkey_mismatch, passkey_not_for_user.
	 * @param  string $identifier_entered     Username or email the visitor submitted.
	 * @param  bool   $usernameless_enabled   Whether usernameless passkey login is enabled in settings.
	 * @param  bool   $username_was_entered   Whether the current attempt included a username/email field value.
	 * @return \WP_Error
	 */
	private function passkey_login_hint_error(
		string $reason,
		string $identifier_entered,
		bool $usernameless_enabled,
		bool $username_was_entered
	): \WP_Error {
		if ( ! $username_was_entered ) {
			return $this->auth_challenge_unavailable_error();
		}

		$label = esc_html( $this->format_login_identifier_label( $identifier_entered ) );

		if ( 'no_account' === $reason ) {
			if ( $usernameless_enabled ) {
				$message = sprintf(
					/* translators: %s: bold hint to clear the username field (contains HTML). */
					__(
						'No passkey login is available for the username or email shown in the form. If you already registered a passkey, %s.',
						'authentry'
					),
					authentry_passkey_clear_username_hint_html( true )
				);
			} else {
				$message = sprintf(
					/* translators: %s: username or email entered on the login form */
					__( 'No account matches "%s" for passkey sign-in. Check the username or email and try again.', 'authentry' ),
					$label
				);
			}

			return new \WP_Error( 'passkey_no_account', $message );
		}

		if ( 'no_passkeys' === $reason ) {
			if ( $usernameless_enabled ) {
				$message = sprintf(
					/* translators: 1: username or email, 2: bold hint (contains HTML). */
					__(
						'No passkey is registered for "%1$s". If your passkey belongs to another sign-in name, %2$s. Otherwise sign in with your password and add a passkey from your account.',
						'authentry'
					),
					$label,
					authentry_passkey_clear_username_hint_html( false )
				);
			} else {
				$message = sprintf(
					/* translators: %s: username or email entered on the login form */
					__(
						'No passkey is registered for "%s". Sign in with your password or use the username or email for the account that has your passkey.',
						'authentry'
					),
					$label
				);
			}

			return new \WP_Error( 'passkey_no_passkeys_for_user', $message );
		}

		if ( 'passkey_mismatch' === $reason ) {
			if ( $usernameless_enabled ) {
				$message = sprintf(
					/* translators: 1: username or email, 2: bold hint (contains HTML). */
					__(
						'This passkey does not belong to "%1$s". %2$s.',
						'authentry'
					),
					$label,
					authentry_passkey_clear_username_hint_html( false )
				);
			} else {
				$message = sprintf(
					/* translators: %s: username or email entered on the login form */
					__( 'This passkey does not match "%s". Use the username or email for the account that owns this passkey.', 'authentry' ),
					$label
				);
			}

			$code = 'passkey_username_mismatch';
		} else {
			if ( $usernameless_enabled ) {
				$message = sprintf(
					/* translators: 1: username or email, 2: bold hint (contains HTML). */
					__(
						'This passkey is not registered for "%1$s". %2$s.',
						'authentry'
					),
					$label,
					authentry_passkey_clear_username_hint_html( false )
				);
			} else {
				$message = sprintf(
					/* translators: %s: username or email entered on the login form */
					__( 'This passkey is not registered for "%s". Check the username or email and try again.', 'authentry' ),
					$label
				);
			}

			$code = 'passkey_not_for_user';
		}

		return new \WP_Error( $code, $message );
	}

	/**
	 * Generic passkey login failure that does not reveal account or credential state.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return \WP_Error
	 */
	private function generic_passkey_login_failed_error(): \WP_Error {
		return new \WP_Error(
			'passkey_login_failed',
			__( 'We couldn\'t sign you in with a passkey. Try again, use a different passkey, or sign in with your password.', 'authentry' )
		);
	}

	/**
	 * Sanitize the username or email label shown in login error messages.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $identifier_entered Raw value from the login form or REST request.
	 * @return string                     Safe label for sprintf/translation output.
	 */
	private function format_login_identifier_label( string $identifier_entered ): string {
		$identifier_entered = sanitize_text_field( $identifier_entered );

		if ( '' === $identifier_entered ) {
			return __( 'this account', 'authentry' );
		}

		if ( is_email( $identifier_entered ) ) {
			return sanitize_email( $identifier_entered );
		}

		return sanitize_user( $identifier_entered, true );
	}

	/**
	 * WebAuthn user handle for registration: opaque for new accounts, legacy numeric when passkeys already exist.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int $user_id WordPress user ID.
	 * @return array{id:mixed,user_id_encoding:string} Handle payload for creation options.
	 */
	private function get_registration_user_handle_for_user( int $user_id ): array {
		if ( $this->count_user_credentials( $user_id ) > 0 ) {
			return [
				'id'                => $user_id,
				'user_id_encoding'  => '',
			];
		}

		return [
			'id'               => $this->get_or_create_opaque_user_handle( $user_id ),
			'user_id_encoding' => 'base64url',
		];
	}

	/**
	 * Load or create a stable opaque WebAuthn user handle stored in user meta.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int $user_id WordPress user ID.
	 * @return string      base64url-encoded 32-byte handle.
	 */
	private function get_or_create_opaque_user_handle( int $user_id ): string {
		$meta_key = 'authentry_webauthn_user_handle';
		$stored   = get_user_meta( $user_id, $meta_key, true );

		if ( is_string( $stored ) && strlen( $stored ) >= 16 ) {
			return $stored;
		}

		try {
			$handle = $this->base64url_encode( random_bytes( 32 ) );
		} catch ( \Exception $e ) {
			authentry_log( 'Failed to generate user handle', [ 'error' => $e->getMessage() ] );
			return $this->base64url_encode( hash( 'sha256', (string) $user_id . wp_salt( 'auth' ), true ) );
		}

		update_user_meta( $user_id, $meta_key, $handle );

		return $handle;
	}
}