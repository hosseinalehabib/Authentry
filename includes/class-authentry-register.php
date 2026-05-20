<?php
/**
 * Registration form integration for Authentry.
 *
 * Hooks into the WordPress registration form so visitors can optionally
 * create a passkey before submit; the credential is verified and stored
 * when the new user row is created.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */
defined( 'ABSPATH' ) || exit;

/**
 * Registration form integration class.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Register {

	/**
	 * Maximum accepted length for the JSON credential payload (bytes).
	 *
	 * @since 1.0.0
	 * @var   int
	 */
	private const SIGNUP_CREDENTIAL_JSON_MAX_BYTES = 65536;

	/**
	 * WebAuthn handler used to verify credentials after signup.
	 *
	 * @since 1.0.0
	 * @var   Authentry_Auth
	 */
	private Authentry_Auth $auth;

	/**
	 * Constructor — receives the auth service for post-registration verification.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param Authentry_Auth $auth WebAuthn registration and verification logic.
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
		// Core wp-login.php registration screen integration (optional passkey before submit).
		$wp_register_enabled = '1' === authentry_get( 'enable_register_form', '1' );
		// WooCommerce “My account” registration can submit the same hidden fields when WC integration is on.
		$wc_register_enabled = class_exists( 'WooCommerce' ) && '1' === authentry_get( 'enable_wc_register', '1' );

		if ( $wp_register_enabled ) {
			add_action( 'register_form', [ $this, 'render_register_notice' ] );
		}

		if ( $wp_register_enabled || $wc_register_enabled ) {
			add_action( 'user_register', [ $this, 'handle_user_register' ], 10, 1 );
		}
	}

	/**
	 * Render passkey signup UI and hidden fields on the core registration form.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function render_register_notice(): void {
		$this->render_signup_passkey_ui();
	}

	/**
	 * Output the optional passkey block used on core registration and WooCommerce registration forms.
	 *
	 * The intro sentence reflects whether usernameless passkey login is enabled under Authentry → General.
	 * Markup and field names match what {@see Authentry.registerSignupForWpRegisterForm} expects in public JS.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function render_signup_passkey_ui(): void {
		// Security → password-first blocks signup passkey enrollment (no prior password login exists yet).
		if ( authentry_is_password_first_required() ) {
			return;
		}

		// Mirrors General → “Enable usernameless passkey login”: copy mentions username omission only when that mode is on.
		$usernameless_enabled = '1' === authentry_get( 'enable_usernameless_login', '1' );
		?>
		<div class="authentry-register-notice authentry-register-ui" id="authentry-register-ui" data-authentry-signup="1">
			<p class="description">
				<span class="authentry-icon-sm" aria-hidden="true">🔑</span>
				<?php
				if ( $usernameless_enabled ) {
					// Usernameless flow: sign-in can skip both password and username when the browser supports it.
					esc_html_e( 'Optional: register a passkey now so you can sign in without a password and username next time.', 'authentry' );
				} else {
					// Password-only omission: users still enter username (or email) at login.
					esc_html_e( 'Optional: register a passkey now so you can sign in without a password next time.', 'authentry' );
				}
				?>
			</p>
			<p class="authentry-register-actions">
				<?php // Use only authentry-btn so Appearance “Primary color” wins over wp-core-ui .button-primary on wp-login.php. ?>
				<button type="button" class="authentry-btn" id="authentry-signup-register-btn">
					<?php echo esc_html( authentry_get_register_button_text() ); ?>
				</button>
			</p>
			<div class="authentry-signup-status" id="authentry-signup-status" role="status" aria-live="polite"></div>
			<div class="authentry-signup-hidden-fields">
				<?php wp_nonce_field( 'authentry_signup_passkey', 'authentry_signup_nonce' ); ?>
				<label for="authentry_signup_credential_json" class="screen-reader-text">
					<?php esc_html_e( 'Passkey credential (internal)', 'authentry' ); ?>
				</label>
				<textarea name="authentry_signup_credential_json" id="authentry_signup_credential_json" cols="40" rows="3" autocomplete="off"></textarea>
				<input type="hidden" name="authentry_signup_session_token" id="authentry_signup_session_token" value="" autocomplete="off" />
				<input type="hidden" name="authentry_signup_device_name" id="authentry_signup_device_name" value="" autocomplete="off" />
			</div>
		</div>
		<?php
	}

	/**
	 * After WordPress creates the user, persist an optional passkey from the POST body.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param int $user_id The newly created user's ID.
	 * @return void
	 */
	public function handle_user_register( int $user_id ): void {
		if ( $user_id <= 0 ) {
			return;
		}

		if ( empty( $_POST['authentry_signup_credential_json'] ) ) {
			return;
		}

		$nonce = isset( $_POST['authentry_signup_nonce'] )
			? sanitize_text_field( wp_unslash( (string) $_POST['authentry_signup_nonce'] ) )
			: '';

		if ( '' === $nonce || ! wp_verify_nonce( $nonce, 'authentry_signup_passkey' ) ) {
			return;
		}

		if ( authentry_is_password_first_required() ) {
			return;
		}

		$raw_json = isset( $_POST['authentry_signup_credential_json'] )
			? wp_unslash( (string) $_POST['authentry_signup_credential_json'] )
			: '';

		if ( '' === $raw_json || strlen( $raw_json ) > self::SIGNUP_CREDENTIAL_JSON_MAX_BYTES ) {
			return;
		}

		$credential = json_decode( $raw_json, true );
		if ( ! is_array( $credential ) || ! $this->is_valid_registration_credential_shape( $credential ) ) {
			return;
		}

		$session_token = isset( $_POST['authentry_signup_session_token'] )
			? $this->auth->sanitize_challenge_session_token( wp_unslash( (string) $_POST['authentry_signup_session_token'] ) )
			: '';

		if ( '' === $session_token ) {
			return;
		}

		$device_name = isset( $_POST['authentry_signup_device_name'] )
			? sanitize_text_field( wp_unslash( (string) $_POST['authentry_signup_device_name'] ) )
			: '';

		if ( ! $this->auth->user_can_register_passkey( $user_id ) ) {
			return;
		}

		$result = $this->auth->verify_registration( $user_id, $credential, $session_token, $device_name, 'signup' );

		if ( is_wp_error( $result ) ) {
			return;
		}
	}

	/**
	 * Validate the decoded credential array shape before calling verify_registration().
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param array $credential Decoded JSON from the browser.
	 * @return bool True when the structure is acceptable.
	 */
	private function is_valid_registration_credential_shape( array $credential ): bool {
		if ( empty( $credential['id'] ) || ! is_string( $credential['id'] ) ) {
			return false;
		}

		if ( empty( $credential['type'] ) || 'public-key' !== $credential['type'] ) {
			return false;
		}

		if ( empty( $credential['response'] ) || ! is_array( $credential['response'] ) ) {
			return false;
		}

		$response = $credential['response'];

		if ( empty( $response['clientDataJSON'] ) || ! is_string( $response['clientDataJSON'] ) ) {
			return false;
		}

		if ( empty( $response['attestationObject'] ) || ! is_string( $response['attestationObject'] ) ) {
			return false;
		}

		return true;
	}
}
