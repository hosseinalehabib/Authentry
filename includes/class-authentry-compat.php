<?php
/**
 * Compatibility shims for third-party login / 2FA plugins during passkey login.
 *
 * A passkey is phishing-resistant multi-factor, so by default it satisfies 2FA.
 * Shims run only while {@see Authentry_Auth::is_passkey_login_in_progress()} is true.
 *
 * @package Authentry
 * @since   1.2.0
 * @author  Hossein <hi@hossein.uk>
 */

defined( 'ABSPATH' ) || exit;

/**
 * Third-party plugin compatibility for passkey authentication.
 *
 * @since  1.2.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Compat {

	/**
	 * Whether the passkey-satisfies-2FA shims are currently registered.
	 *
	 * @since 1.2.0
	 * @var   bool
	 */
	private bool $shims_active = false;

	/**
	 * Register WordPress hooks.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		// Attach shims just before passkey login fires third-party hooks.
		add_action( 'authentry_before_passkey_login_hooks', [ $this, 'maybe_activate_shims' ] );
		add_action( 'authentry_after_passkey_login_hooks', [ $this, 'deactivate_shims' ] );
	}

	/**
	 * Whether a passkey login should satisfy third-party 2FA challenges.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return bool True when 2FA shims may run.
	 */
	public static function passkey_satisfies_2fa(): bool {
		/**
		 * Filter whether a successful passkey login satisfies third-party 2FA.
		 *
		 * Return false to leave 2FA plugins in control (they may prompt or block).
		 *
		 * @since 1.2.0
		 *
		 * @param bool $satisfies Default true.
		 */
		return (bool) apply_filters( 'authentry_passkey_satisfies_2fa', true );
	}

	/**
	 * Activate 2FA bypass shims when a passkey login is in progress.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function maybe_activate_shims(): void {
		if ( $this->shims_active ) {
			return;
		}

		if ( ! Authentry_Auth::is_passkey_login_in_progress() ) {
			return;
		}

		if ( ! self::passkey_satisfies_2fa() ) {
			return;
		}

		// Two Factor (wordpress.org/plugins/two-factor): empty providers = no 2FA challenge.
		add_filter( 'two_factor_enabled_providers_for_user', [ $this, 'filter_two_factor_providers' ], 10, 2 );

		// Shared by Two Factor and WP 2FA: allow REST authenticate during passkey verify.
		add_filter( 'two_factor_user_api_login_enable', [ $this, 'filter_api_login_enable' ], 10, 2 );

		// WP 2FA (Melapress): documented skip filter avoids the HTML challenge + exit.
		add_filter( 'wp_2fa_skip_2fa_login_form', [ $this, 'filter_wp_2fa_skip_form' ], 10, 2 );

		$this->shims_active = true;
	}

	/**
	 * Remove 2FA bypass shims after passkey login hooks complete.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function deactivate_shims(): void {
		if ( ! $this->shims_active ) {
			return;
		}

		remove_filter( 'two_factor_enabled_providers_for_user', [ $this, 'filter_two_factor_providers' ], 10 );
		remove_filter( 'two_factor_user_api_login_enable', [ $this, 'filter_api_login_enable' ], 10 );
		remove_filter( 'wp_2fa_skip_2fa_login_form', [ $this, 'filter_wp_2fa_skip_form' ], 10 );

		$this->shims_active = false;
	}

	/**
	 * Allow API/REST authentication checks to pass during a passkey login.
	 *
	 * Used by Two Factor and WP 2FA (`two_factor_user_api_login_enable`).
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  bool $enabled Whether API login is enabled for the user.
	 * @param  int  $user_id User ID.
	 * @return bool
	 */
	public function filter_api_login_enable( $enabled, $user_id = 0 ): bool {
		unset( $user_id );

		if ( ! Authentry_Auth::is_passkey_login_in_progress() ) {
			return (bool) $enabled;
		}

		return true;
	}

	/**
	 * Clear Two Factor providers for the user during a passkey login.
	 *
	 * Verified filter name in two-factor `Two_Factor_Core::get_enabled_providers_for_user()`.
	 * An empty list makes `is_user_using_two_factor()` false so `wp_login` returns without exit.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $enabled_providers Provider class keys.
	 * @param  int   $user_id           WordPress user ID.
	 * @return array                    Empty array while passkey login is in progress.
	 */
	public function filter_two_factor_providers( $enabled_providers, $user_id = 0 ): array {
		unset( $user_id );

		if ( ! Authentry_Auth::is_passkey_login_in_progress() ) {
			return is_array( $enabled_providers ) ? $enabled_providers : [];
		}

		return [];
	}

	/**
	 * Tell WP 2FA to skip its second-factor HTML form during passkey login.
	 *
	 * Verified filter name: `wp_2fa_skip_2fa_login_form` (WP_2FA_PREFIX . 'skip_2fa_login_form').
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  bool     $skip Whether to skip the 2FA form.
	 * @param  \WP_User $user Authenticated user.
	 * @return bool           True while passkey login is in progress.
	 */
	public function filter_wp_2fa_skip_form( $skip, $user = null ): bool {
		unset( $user );

		if ( ! Authentry_Auth::is_passkey_login_in_progress() ) {
			return (bool) $skip;
		}

		return true;
	}
}
