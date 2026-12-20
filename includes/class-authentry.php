<?php
/**
 * Core plugin class that wires all components and registers hooks.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */

defined( 'ABSPATH' ) || exit;

/**
 * Core plugin orchestrator.
 *
 * Receives all component dependencies via constructor injection and
 * registers WordPress hooks through each component's own register_hooks() method.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry {

	/**
	 * REST API component.
	 *
	 * @since 1.0.0
	 * @var   Authentry_API
	 */
	private Authentry_API $api;

	/**
	 * Admin settings component.
	 *
	 * @since 1.0.0
	 * @var   Authentry_Admin
	 */
	private Authentry_Admin $admin;

	/**
	 * User profile component.
	 *
	 * @since 1.0.0
	 * @var   Authentry_Profile
	 */
	private Authentry_Profile $profile;

	/**
	 * Login form integration component.
	 *
	 * @since 1.0.0
	 * @var   Authentry_Login
	 */
	private Authentry_Login $login;

	/**
	 * Registration form integration component.
	 *
	 * @since 1.0.0
	 * @var   Authentry_Register
	 */
	private Authentry_Register $register;

	/**
	 * WooCommerce integration component.
	 *
	 * @since 1.0.0
	 * @var   Authentry_WooCommerce
	 */
	private Authentry_WooCommerce $woocommerce;

	/**
	 * Shortcode component.
	 *
	 * @since 1.0.0
	 * @var   Authentry_Shortcode
	 */
	private Authentry_Shortcode $shortcode;

	/**
	 * Passkey setup reminder component.
	 *
	 * @since 1.1.0
	 * @var   Authentry_Passkey_Reminder
	 */
	private Authentry_Passkey_Reminder $reminder;

	/**
	 * Third-party login / 2FA compatibility component.
	 *
	 * @since 1.2.0
	 * @var   Authentry_Compat
	 */
	private Authentry_Compat $compat;

	/**
	 * WebAuthn auth handler (password-first policy tracking).
	 *
	 * @since 1.0.0
	 * @var   Authentry_Auth
	 */
	private Authentry_Auth $auth;

	/**
	 * Constructor — receives all dependencies.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  Authentry_Auth             $auth        WebAuthn handler.
	 * @param  Authentry_API              $api         REST API component.
	 * @param  Authentry_Admin            $admin       Admin settings component.
	 * @param  Authentry_Profile          $profile     User profile component.
	 * @param  Authentry_Login            $login       Login form component.
	 * @param  Authentry_Register         $register    Register form component.
	 * @param  Authentry_WooCommerce      $woocommerce WooCommerce integration.
	 * @param  Authentry_Shortcode        $shortcode   Shortcode component.
	 * @param  Authentry_Passkey_Reminder $reminder    Passkey reminder component.
	 * @param  Authentry_Compat           $compat      Third-party compatibility component.
	 */
	public function __construct(
		Authentry_Auth $auth,
		Authentry_API $api,
		Authentry_Admin $admin,
		Authentry_Profile $profile,
		Authentry_Login $login,
		Authentry_Register $register,
		Authentry_WooCommerce $woocommerce,
		Authentry_Shortcode $shortcode,
		Authentry_Passkey_Reminder $reminder,
		Authentry_Compat $compat
	) {
		$this->auth         = $auth;
		$this->api          = $api;
		$this->admin        = $admin;
		$this->profile      = $profile;
		$this->login        = $login;
		$this->register     = $register;
		$this->woocommerce  = $woocommerce;
		$this->shortcode    = $shortcode;
		$this->reminder     = $reminder;
		$this->compat       = $compat;
	}

	/**
	 * Run the plugin — register all hooks.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function run(): void {
		$this->api->register_hooks();
		$this->admin->register_hooks();
		$this->profile->register_hooks();
		$this->login->register_hooks();
		$this->register->register_hooks();
		$this->woocommerce->register_hooks();
		$this->shortcode->register_hooks();
		$this->reminder->register_hooks();
		$this->compat->register_hooks();

		// Allow shortcodes and other code to load passkey JS/CSS when output runs after the main enqueue hook.
		add_action( 'authentry_enqueue_public_assets', [ $this, 'enqueue_public_assets' ] );

		// Enqueue public assets only where passkey UI may appear (login_enqueue_scripts always loads wp-login.php).
		add_action( 'wp_enqueue_scripts', [ $this, 'maybe_enqueue_public_assets' ] );
		add_action( 'login_enqueue_scripts', [ $this, 'enqueue_public_assets' ] );

		add_action( 'wp_login', [ $this, 'track_password_login_for_passkey_policy' ], 10, 2 );

		// Enqueue the same bundle on wp-admin user profile screens (profile.php has no wp_enqueue_scripts).
		add_action( 'admin_enqueue_scripts', [ $this, 'enqueue_public_assets_on_admin_user_screens' ] );
	}

	/**
	 * Load passkey public JS/CSS on user profile screens in wp-admin.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param string $hook_suffix Current admin screen basename from {@see get_current_screen()}.
	 * @return void
	 */
	/**
	 * Conditionally enqueue public assets on the front end when passkey UI is likely needed.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function maybe_enqueue_public_assets(): void {
		if ( $this->should_enqueue_public_assets_on_frontend() ) {
			$this->enqueue_public_assets();
		}
	}

	/**
	 * Record a successful password login for the password-first passkey policy.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param string   $user_login Username.
	 * @param \WP_User $user       User object.
	 * @return void
	 */
	public function track_password_login_for_passkey_policy( string $user_login, \WP_User $user ): void {
		unset( $user_login );

		if ( Authentry_Auth::is_passkey_login_in_progress() ) {
			return;
		}

		$this->auth->mark_password_login_verified( (int) $user->ID );
	}

	/**
	 * Whether the current front-end request should load passkey CSS/JS.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return bool
	 */
	private function should_enqueue_public_assets_on_frontend(): bool {
		if ( is_admin() ) {
			return false;
		}

		if ( $this->current_page_has_authentry_shortcode() ) {
			return true;
		}

		if ( Authentry_WooCommerce::is_checkout_login_enabled() ) {
			return true;
		}

		if ( class_exists( 'WooCommerce' ) && function_exists( 'is_account_page' ) && is_account_page() ) {
			if ( '1' === authentry_get( 'enable_wc_login', '1' ) ) {
				return true;
			}
			if ( '1' === authentry_get( 'enable_wc_register', '1' ) && ! is_user_logged_in() ) {
				return true;
			}
			if ( is_user_logged_in() && $this->is_wc_passkeys_account_context() ) {
				return true;
			}
		}

		if ( is_user_logged_in() && '1' === authentry_get( 'enable_passkey_reminder', '0' ) && '1' === authentry_get( 'passkey_reminder_show_wc_account', '1' ) ) {
			if ( class_exists( 'WooCommerce' ) && function_exists( 'is_account_page' ) && is_account_page() ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Detect Authentry shortcodes in the main queried post content.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return bool
	 */
	private function current_page_has_authentry_shortcode(): bool {
		if ( ! is_singular() ) {
			return false;
		}

		$post = get_post();
		if ( ! $post instanceof \WP_Post ) {
			return false;
		}

		$tags = [ 'authentry_button', 'authentry_register', 'authentry_manage' ];
		foreach ( $tags as $tag ) {
			if ( has_shortcode( $post->post_content, $tag ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Whether WooCommerce My Account is showing passkey management for the logged-in customer.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return bool
	 */
	private function is_wc_passkeys_account_context(): bool {
		if ( ! function_exists( 'is_wc_endpoint_url' ) ) {
			return false;
		}

		if ( '1' !== authentry_get( 'enable_wc_passkeys_endpoint', '1' ) ) {
			return false;
		}

		$location = authentry_get( 'wc_my_account_location', 'edit-account' );

		if ( 'endpoint' === $location ) {
			return is_wc_endpoint_url( 'passkeys' );
		}

		return is_wc_endpoint_url( 'edit-account' );
	}

	public function enqueue_public_assets_on_admin_user_screens( string $hook_suffix ): void {
		// Only the screens that render {@see Authentry_Profile::render_profile_section()}.
		if ( ! in_array( $hook_suffix, [ 'profile.php', 'user-edit.php' ], true ) ) {
			return;
		}

		$this->enqueue_public_assets();
	}

	/**
	 * Enqueue public-facing CSS and JS.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function enqueue_public_assets(): void {
		// Public assets live directly under /public/ (not /public/css or /public/js).
		wp_enqueue_style(
			'authentry-public',
			AUTHENTRY_PLUGIN_URL . 'public/authentry-public.css',
			[],
			AUTHENTRY_VERSION
		);

		// Apply Appearance "Primary color" to CSS variables immediately (avoids unstyled or wrong color before JS runs).
		$primary_color = authentry_get( 'primary_color', '#2271b1' );
		$primary_safe  = sanitize_hex_color( $primary_color ) ?: '#2271b1';
		$primary_hover = authentry_darken_hex_color( $primary_safe, 0.12 );
		wp_add_inline_style(
			'authentry-public',
			sprintf(
				':root{--authentry-primary:%1$s;--authentry-primary-h:%2$s;}',
				esc_attr( $primary_safe ),
				esc_attr( $primary_hover )
			)
		);

		wp_enqueue_script(
			'authentry-public',
			AUTHENTRY_PLUGIN_URL . 'public/authentry-public.js',
			[],
			AUTHENTRY_VERSION,
			true
		);

		// Base payload for authentry-public.js; login-specific keys are merged when this runs on wp-login.php.
		$localized = [
			'apiUrl'       => esc_url( rest_url( 'authentry/v1' ) ),
			'nonce'        => wp_create_nonce( 'wp_rest' ),
			'currentUserId'=> (int) get_current_user_id(),
			'redirectUrl'  => esc_url( authentry_safe_redirect_url( (string) authentry_get( 'redirect_url', home_url( '/' ) ) ) ),
			'enableUsernamelessLogin' => '1' === authentry_get( 'enable_usernameless_login', '1' ),
			'enableConditionalUi' => '1' === authentry_get( 'enable_conditional_ui', '1' ) && '1' === authentry_get( 'enable_usernameless_login', '1' ),
			'buttonText'   => authentry_get_button_text(),
			'registerButtonText' => authentry_get_register_button_text(),
			'primaryColor' => $primary_safe,
			'primaryColorHover' => $primary_hover,
			'usernameSelectors' => authentry_get_login_username_selectors(),
			'visitorRules' => [
				'deviceMobile'    => '1' === authentry_get( 'visitor_device_mobile', '1' ),
				'deviceTablet'    => '1' === authentry_get( 'visitor_device_tablet', '1' ),
				'deviceDesktop'   => '1' === authentry_get( 'visitor_device_desktop', '1' ),
				'browserChrome'   => '1' === authentry_get( 'visitor_browser_chrome', '1' ),
				'browserSafari'   => '1' === authentry_get( 'visitor_browser_safari', '1' ),
				'browserEdge'     => '1' === authentry_get( 'visitor_browser_edge', '1' ),
				'browserFirefox'  => '1' === authentry_get( 'visitor_browser_firefox', '1' ),
			],
			'i18n'         => [
				'loading'           => esc_html__( 'Authenticating…', 'authentry' ),
				'usernamelessLoading' => esc_html__( 'Authenticating with passkey…', 'authentry' ),
				'fallbackToUsername'  => esc_html__( 'Passkey account selection is unavailable. Enter username or email to continue.', 'authentry' ),
				'success'           => esc_html__( 'Success! Redirecting…', 'authentry' ),
				'error'             => esc_html__( 'Authentication failed. Please try again.', 'authentry' ),
				'notSupported'      => esc_html__( 'Passkeys are not supported in this browser.', 'authentry' ),
				'enterUsername'     => esc_html__( 'Please enter your username or email first.', 'authentry' ),
				'registering'       => esc_html__( 'Follow your device prompt to register…', 'authentry' ),
				'registerSuccess'   => esc_html__( 'Passkey registered successfully!', 'authentry' ),
				'registerError'     => esc_html__( 'Failed to register passkey. Please try again.', 'authentry' ),
				'confirmDelete'     => esc_html__( 'Are you sure you want to delete this passkey?', 'authentry' ),
				'deleteSuccess'     => esc_html__( 'Passkey deleted successfully.', 'authentry' ),
				'renameSuccess'     => esc_html__( 'Passkey renamed successfully.', 'authentry' ),
				'cancel'            => esc_html__( 'Cancel', 'authentry' ),
				'processCancelled'  => esc_html__( 'Process cancelled.', 'authentry' ),
				'signupPasskeyReady' => esc_html__( 'Passkey ready. Submit the form to finish creating your account.', 'authentry' ),
				'usePasswordInstead' => esc_html__( 'Use password instead', 'authentry' ),
				'usePasskeyInstead'  => esc_html__( 'Use passkey instead', 'authentry' ),
				'clearUsernameHint'  => esc_html__( 'If you already registered a passkey, clear the username field and sign in with your passkey only.', 'authentry' ),
				'alreadyHasPasskey'  => esc_html__( 'This device already has a passkey for your account.', 'authentry' ),
				'confirmRemoveAll'   => esc_html__( 'Remove all passkeys for this user? This cannot be undone.', 'authentry' ),
				'removeAllSuccess'   => esc_html__( 'All passkeys removed.', 'authentry' ),
			],
		];

		// Always ship the core login layout key so wp-login.php always receives it (avoids fragile hook / global timing). The markup also exposes data-authentry-button-position on #authentry-login-wrap.
		$core_button_position = sanitize_text_field( (string) authentry_get( 'button_position', 'after' ) );

		if ( ! in_array( $core_button_position, [ 'before', 'after', 'replace' ], true ) ) {
			$core_button_position = 'after';
		}

		$localized['coreLoginButtonPosition'] = $core_button_position;

		// WooCommerce “My account” (and any front-end template using the default login form) reads the same option.
		if ( class_exists( 'WooCommerce' ) ) {
			$wc_button_position = sanitize_text_field( (string) authentry_get( 'button_position', 'after' ) );

			if ( ! in_array( $wc_button_position, [ 'before', 'after', 'replace' ], true ) ) {
				$wc_button_position = 'after';
			}

			$localized['wcLoginButtonPosition'] = $wc_button_position;
		}

		wp_localize_script(
			'authentry-public',
			'authentryData',
			$localized
		);
	}
}
