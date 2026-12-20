<?php
/**
 * Grouped plugin settings stored in three wp_options rows (performance-tuned autoload).
 *
 * @package Authentry
 * @since   1.0.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Central settings registry with in-request caching (one DB read per group).
 *
 * @since 1.0.0
 */
class Authentry_Settings {

	/**
	 * Hot path: localized on passkey front-end screens (autoload yes).
	 */
	public const GROUP_PUBLIC = 'public';

	/**
	 * Feature toggles and layout (autoload no).
	 */
	public const GROUP_FEATURES = 'features';

	/**
	 * Security, WebAuthn RP, uninstall (autoload no).
	 */
	public const GROUP_SECURITY = 'security';

	/**
	 * wp_options option_name for the public group.
	 */
	public const OPTION_PUBLIC = 'authentry_settings_public';

	/**
	 * wp_options option_name for the features group.
	 */
	public const OPTION_FEATURES = 'authentry_settings_features';

	/**
	 * wp_options option_name for the security group.
	 */
	public const OPTION_SECURITY = 'authentry_settings_security';

	/**
	 * In-request cache of decoded option arrays.
	 *
	 * @var array<string, array<string, mixed>|false>
	 */
	private static array $group_cache = [];

	/**
	 * Map setting keys to their storage group.
	 *
	 * @var array<string, string>|null
	 */
	private static ?array $key_group_map = null;

	/**
	 * Read a single setting (loads at most one option group per request).
	 *
	 * @since 1.0.0
	 *
	 * @param string $key     Setting key (short name, e.g. `button_text`).
	 * @param mixed  $default Returned when the key is not stored.
	 * @return mixed
	 */
	public static function get( string $key, $default = null ) {
		$group = self::get_group_for_key( $key );
		if ( null === $group ) {
			return $default;
		}

		$values = self::get_group( $group );

		if ( ! array_key_exists( $key, $values ) ) {
			return $default;
		}

		return $values[ $key ];
	}

	/**
	 * Whether a security-group option row exists in the database.
	 *
	 * @since 1.0.0
	 *
	 * @return bool
	 */
	public static function security_option_exists(): bool {
		return false !== self::get_group_raw( self::GROUP_SECURITY );
	}

	/**
	 * Allowed roles with “never saved” semantics (null = use dynamic defaults).
	 *
	 * @since 1.0.0
	 *
	 * @return array<string>|null Null when the admin has never saved role restrictions.
	 */
	public static function get_allowed_roles_raw() {
		$values = self::get_group( self::GROUP_SECURITY );

		if ( ! self::security_option_exists() || ! array_key_exists( 'allowed_roles', $values ) ) {
			return null;
		}

		$roles = $values['allowed_roles'];

		return is_array( $roles ) ? $roles : null;
	}

	/**
	 * wp_options name for a group slug.
	 *
	 * @since 1.0.0
	 *
	 * @param string $group One of {@see self::GROUP_PUBLIC}, {@see self::GROUP_FEATURES}, {@see self::GROUP_SECURITY}.
	 * @return string
	 */
	public static function get_option_name( string $group ): string {
		switch ( $group ) {
			case self::GROUP_FEATURES:
				return self::OPTION_FEATURES;
			case self::GROUP_SECURITY:
				return self::OPTION_SECURITY;
			default:
				return self::OPTION_PUBLIC;
		}
	}

	/**
	 * HTML form field name for a key inside a group (`option[key]`).
	 *
	 * @since 1.0.0
	 *
	 * @param string $group Group slug.
	 * @param string $key   Setting key.
	 * @return string
	 */
	public static function get_input_name( string $group, string $key ): string {
		return self::get_option_name( $group ) . '[' . $key . ']';
	}

	/**
	 * Default values for a group.
	 *
	 * @since 1.0.0
	 *
	 * @param string $group Group slug.
	 * @return array<string, mixed>
	 */
	public static function get_defaults( string $group ): array {
		switch ( $group ) {
			case self::GROUP_FEATURES:
				return self::get_defaults_features();
			case self::GROUP_SECURITY:
				return self::get_defaults_security();
			default:
				return self::get_defaults_public();
		}
	}

	/**
	 * Install default option rows on activation.
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public static function install_defaults(): void {
		if ( false === get_option( self::OPTION_PUBLIC, false ) ) {
			add_option( self::OPTION_PUBLIC, self::get_defaults_public(), '', 'yes' );
		}

		if ( false === get_option( self::OPTION_FEATURES, false ) ) {
			add_option( self::OPTION_FEATURES, self::get_defaults_features(), '', 'no' );
		}

		if ( false === get_option( self::OPTION_SECURITY, false ) ) {
			add_option( self::OPTION_SECURITY, self::get_defaults_security(), '', 'no' );
		}
	}

	/**
	 * Delete grouped options (uninstall).
	 *
	 * @since 1.0.0
	 *
	 * @return void
	 */
	public static function delete_all(): void {
		delete_option( self::OPTION_PUBLIC );
		delete_option( self::OPTION_FEATURES );
		delete_option( self::OPTION_SECURITY );
	}

	/**
	 * Merge, sanitize, and persist one group from a Settings API save.
	 *
	 * @since 1.0.0
	 *
	 * @param string $group Group slug.
	 * @param mixed  $input Raw POST subset for this option.
	 * @return array<string, mixed>
	 */
	public static function sanitize_and_merge( string $group, $input ): array {
		$defaults = self::get_defaults( $group );
		$current  = self::get_group( $group );
		$incoming = is_array( $input ) ? $input : [];

		$merged = array_merge( $defaults, $current, $incoming );

		// Migrate renamed setting from 1.0.0 beta key when present in saved data.
		if ( array_key_exists( 'passkey_reminder_show_frontend', $merged ) && ! array_key_exists( 'passkey_reminder_show_wc_account', $incoming ) ) {
			$merged['passkey_reminder_show_wc_account'] = $merged['passkey_reminder_show_frontend'];
			unset( $merged['passkey_reminder_show_frontend'] );
		}

		return self::apply_sanitizers( $group, $merged );
	}

	/**
	 * Arguments for register_setting() on WordPress 6.6+.
	 *
	 * @since 1.0.0
	 *
	 * @param string   $group             Group slug.
	 * @param callable $sanitize_callback Callable receiving submitted array.
	 * @return array<string, mixed>
	 */
	public static function get_register_setting_args( string $group, callable $sanitize_callback ): array {
		return [
			'type'              => 'array',
			'sanitize_callback' => $sanitize_callback,
			'default'           => self::get_defaults( $group ),
			'autoload'          => ( self::GROUP_PUBLIC === $group ),
		];
	}

	/**
	 * Prime in-request cache after a group is updated.
	 *
	 * @since 1.0.0
	 *
	 * @param string $group Group slug.
	 * @return void
	 */
	public static function bust_group_cache( string $group ): void {
		unset( self::$group_cache[ $group ] );
	}

	/**
	 * Default public (autoloaded) settings.
	 *
	 * @return array<string, mixed>
	 */
	public static function get_defaults_public(): array {
		return [
			'primary_color'              => '#2271b1',
			'redirect_url'               => home_url( '/' ),
			'enable_usernameless_login'  => '1',
			'enable_conditional_ui'      => '1',
			'button_text'                => 'Sign in with Passkey',
			'register_button_text'       => 'Add a passkey',
			'button_position'            => 'after',
			'passkey_reminder_message'   => 'You have not registered a passkey yet. Add one from your profile to sign in faster and more securely without a password.',
			'visitor_device_mobile'      => '1',
			'visitor_device_tablet'      => '1',
			'visitor_device_desktop'     => '1',
			'visitor_browser_chrome'     => '1',
			'visitor_browser_safari'     => '1',
			'visitor_browser_edge'       => '1',
			'visitor_browser_firefox'    => '1',
		];
	}

	/**
	 * Default feature toggles (not autoloaded).
	 *
	 * @return array<string, mixed>
	 */
	public static function get_defaults_features(): array {
		return [
			'enable_login_form'             => '1',
			'enable_register_form'          => '1',
			'enable_wc_login'               => '1',
			'enable_wc_register'            => '1',
			'enable_wc_checkout'            => '1',
			'enable_wc_passkeys_endpoint'   => '1',
			'wc_my_account_location'        => 'edit-account',
			'button_style'                  => 'default',
			'show_icon'                     => '1',
			'passkey_remember_me'           => 'checkbox',
			'enable_passkey_reminder'         => '0',
			'passkey_reminder_show_admin'     => '1',
			'passkey_reminder_show_wc_account'=> '1',
			'passkey_reminder_dismiss_mode'   => 'until_passkey',
			'passkey_reminder_show_again'     => '0',
			'passkey_reminder_dismiss_days'   => 7,
		];
	}

	/**
	 * Default security settings (not autoloaded).
	 *
	 * @return array<string, mixed>
	 */
	public static function get_defaults_security(): array {
		return [
			'max_passkeys'                 => 5,
			'challenge_expiry'             => 300,
			'require_password_first'       => '0',
			'run_authenticate_filter'      => '1',
			'detailed_login_errors'        => '0',
			'user_verification'            => 'preferred',
			'rate_limit_max'               => 10,
			'rate_limit_window'            => 60,
			'ip_source'                    => 'remote_addr',
			'trusted_proxies'              => '',
			'rp_id'                        => authentry_get_default_rp_id(),
			'rp_name'                      => get_bloginfo( 'name' ),
			'remove_data_on_uninstall'     => '0',
		];
	}

	/**
	 * Resolve which group stores a setting key.
	 *
	 * @param string $key Setting key.
	 * @return string|null Group slug or null when unknown.
	 */
	private static function get_group_for_key( string $key ): ?string {
		if ( null === self::$key_group_map ) {
			self::$key_group_map = [];
			foreach ( array_keys( self::get_defaults_public() ) as $public_key ) {
				self::$key_group_map[ $public_key ] = self::GROUP_PUBLIC;
			}
			foreach ( array_keys( self::get_defaults_features() ) as $feature_key ) {
				self::$key_group_map[ $feature_key ] = self::GROUP_FEATURES;
			}
			foreach ( array_keys( self::get_defaults_security() ) as $security_key ) {
				self::$key_group_map[ $security_key ] = self::GROUP_SECURITY;
			}
			self::$key_group_map['allowed_roles'] = self::GROUP_SECURITY;
		}

		return self::$key_group_map[ $key ] ?? null;
	}

	/**
	 * Load a full group array (cached per request).
	 *
	 * @param string $group Group slug.
	 * @return array<string, mixed>
	 */
	private static function get_group( string $group ): array {
		$raw = self::get_group_raw( $group );

		if ( false === $raw || ! is_array( $raw ) ) {
			return self::get_defaults( $group );
		}

		return array_merge( self::get_defaults( $group ), $raw );
	}

	/**
	 * Read a group from the database without merging defaults.
	 *
	 * @param string $group Group slug.
	 * @return array<string, mixed>|false False when the option row does not exist.
	 */
	private static function get_group_raw( string $group ) {
		if ( array_key_exists( $group, self::$group_cache ) ) {
			return self::$group_cache[ $group ];
		}

		$value = get_option( self::get_option_name( $group ), false );

		if ( false === $value ) {
			self::$group_cache[ $group ] = false;
			return false;
		}

		self::$group_cache[ $group ] = is_array( $value ) ? $value : [];

		return self::$group_cache[ $group ];
	}

	/**
	 * Apply per-key sanitizers after merge.
	 *
	 * @param string               $group  Group slug.
	 * @param array<string, mixed> $values Merged values.
	 * @return array<string, mixed>
	 */
	private static function apply_sanitizers( string $group, array $values ): array {
		if ( self::GROUP_PUBLIC === $group ) {
			$values['primary_color']             = sanitize_hex_color( (string) ( $values['primary_color'] ?? '' ) ) ?: '#2271b1';
			$values['redirect_url']              = authentry_safe_redirect_url( (string) ( $values['redirect_url'] ?? '' ), home_url( '/' ) );
			$values['enable_usernameless_login'] = self::sanitize_checkbox_value( $values['enable_usernameless_login'] ?? '0' );
			$values['enable_conditional_ui']     = self::sanitize_checkbox_value( $values['enable_conditional_ui'] ?? '0' );
			$values['button_text']               = sanitize_text_field( (string) ( $values['button_text'] ?? '' ) );
			$values['register_button_text']      = sanitize_text_field( (string) ( $values['register_button_text'] ?? '' ) );
			$values['button_position']           = self::sanitize_button_position( (string) ( $values['button_position'] ?? 'after' ) );
			$values['passkey_reminder_message']  = sanitize_textarea_field( (string) ( $values['passkey_reminder_message'] ?? '' ) );

			foreach ( [
				'visitor_device_mobile',
				'visitor_device_tablet',
				'visitor_device_desktop',
				'visitor_browser_chrome',
				'visitor_browser_safari',
				'visitor_browser_edge',
				'visitor_browser_firefox',
			] as $visitor_key ) {
				$values[ $visitor_key ] = self::sanitize_checkbox_value( $values[ $visitor_key ] ?? '0' );
			}

			return $values;
		}

		if ( self::GROUP_FEATURES === $group ) {
			foreach ( [
				'enable_login_form',
				'enable_register_form',
				'enable_wc_login',
				'enable_wc_register',
				'enable_wc_checkout',
				'enable_wc_passkeys_endpoint',
				'show_icon',
				'enable_passkey_reminder',
				'passkey_reminder_show_admin',
				'passkey_reminder_show_wc_account',
				'passkey_reminder_show_again',
			] as $checkbox_key ) {
				$values[ $checkbox_key ] = self::sanitize_checkbox_value( $values[ $checkbox_key ] ?? '0' );
			}

			$values['wc_my_account_location'] = self::sanitize_wc_my_account_location( (string) ( $values['wc_my_account_location'] ?? 'edit-account' ) );
			$values['button_style']           = self::sanitize_button_style( (string) ( $values['button_style'] ?? 'default' ) );
			$values['passkey_remember_me']    = self::sanitize_passkey_remember_me( (string) ( $values['passkey_remember_me'] ?? 'checkbox' ) );
			$values['passkey_reminder_dismiss_mode'] = self::sanitize_passkey_reminder_dismiss_mode( (string) ( $values['passkey_reminder_dismiss_mode'] ?? 'until_passkey' ) );
			$values['passkey_reminder_show_again']   = self::sanitize_checkbox_value( $values['passkey_reminder_show_again'] ?? '0' );
			$values['passkey_reminder_dismiss_days'] = self::sanitize_passkey_reminder_dismiss_days(
				$values['passkey_reminder_dismiss_days'] ?? 7,
				'1' === $values['passkey_reminder_show_again']
			);

			return $values;
		}

		if ( array_key_exists( 'allowed_roles', $values ) ) {
			$values['allowed_roles'] = authentry_sanitize_role_slugs(
				is_array( $values['allowed_roles'] ) ? $values['allowed_roles'] : []
			);
		}

		$values['max_passkeys']             = max( 1, min( 20, absint( $values['max_passkeys'] ?? 5 ) ) );
		$values['challenge_expiry']         = max( 60, min( 3600, absint( $values['challenge_expiry'] ?? 300 ) ) );
		$values['require_password_first']   = self::sanitize_checkbox_value( $values['require_password_first'] ?? '0' );
		$values['run_authenticate_filter']  = self::sanitize_checkbox_value( $values['run_authenticate_filter'] ?? '1' );
		$values['detailed_login_errors']    = self::sanitize_checkbox_value( $values['detailed_login_errors'] ?? '0' );
		$values['user_verification']        = self::sanitize_user_verification( (string) ( $values['user_verification'] ?? 'preferred' ) );
		$values['rate_limit_max']           = max( 3, min( 100, absint( $values['rate_limit_max'] ?? 10 ) ) );
		$values['rate_limit_window']        = max( 10, min( 3600, absint( $values['rate_limit_window'] ?? 60 ) ) );
		$values['ip_source']                = self::sanitize_ip_source( (string) ( $values['ip_source'] ?? 'remote_addr' ) );
		$values['trusted_proxies']          = sanitize_textarea_field( (string) ( $values['trusted_proxies'] ?? '' ) );
		$values['rp_id']                    = self::sanitize_rp_id(
			(string) ( $values['rp_id'] ?? authentry_get_default_rp_id() ),
			(string) ( self::get_group( self::GROUP_SECURITY )['rp_id'] ?? authentry_get_default_rp_id() )
		);
		$values['rp_name']                  = sanitize_text_field( (string) ( $values['rp_name'] ?? get_bloginfo( 'name' ) ) );
		$values['remove_data_on_uninstall'] = self::sanitize_checkbox_value( $values['remove_data_on_uninstall'] ?? '0' );

		return $values;
	}

	/**
	 * Validate RP ID: must be the site host or a registrable suffix of it.
	 *
	 * On invalid input, keeps the previous value and adds a settings error.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $candidate New RP ID from the form.
	 * @param  string $previous  Previously stored RP ID.
	 * @return string            Sanitized RP ID to store.
	 */
	private static function sanitize_rp_id( string $candidate, string $previous ): string {
		$candidate = strtolower( sanitize_text_field( $candidate ) );
		$previous  = sanitize_text_field( $previous );
		$site_host = strtolower( authentry_get_default_rp_id() );

		if ( '' === $candidate ) {
			return $site_host;
		}

		if ( self::is_valid_rp_id_for_host( $candidate, $site_host ) ) {
			return $candidate;
		}

		add_settings_error(
			'authentry_rp_id',
			'authentry_rp_id_invalid',
			__( 'RP ID must be this site\'s host or a registrable suffix of it (for example example.com for shop.example.com).', 'authentry' ),
			'error'
		);

		return '' !== $previous ? $previous : $site_host;
	}

	/**
	 * Whether an RP ID is the host itself or a trailing registrable suffix.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $rp_id RP ID candidate.
	 * @param  string $host  Site hostname.
	 * @return bool
	 */
	private static function is_valid_rp_id_for_host( string $rp_id, string $host ): bool {
		if ( '' === $rp_id || '' === $host ) {
			return false;
		}

		if ( $rp_id === $host ) {
			return true;
		}

		// A parent domain needs at least one dot ("com" or "test" alone is a public suffix browsers reject).
		if ( false === strpos( $rp_id, '.' ) ) {
			return false;
		}

		// Suffix match: host ends with ".rp_id".
		$suffix = '.' . $rp_id;
		$len    = strlen( $suffix );
		return strlen( $host ) > $len && substr( $host, -$len ) === $suffix;
	}

	/**
	 * Sanitize the client IP source setting.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $value Raw value.
	 * @return string        One of remote_addr|cloudflare|x_forwarded_for|x_real_ip.
	 */
	private static function sanitize_ip_source( string $value ): string {
		$allowed = [ 'remote_addr', 'cloudflare', 'x_forwarded_for', 'x_real_ip' ];
		$value   = sanitize_key( $value );
		return in_array( $value, $allowed, true ) ? $value : 'remote_addr';
	}

	/**
	 * Sanitize WebAuthn userVerification setting.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $value Raw value.
	 * @return string        preferred|required.
	 */
	private static function sanitize_user_verification( string $value ): string {
		$value = sanitize_key( $value );
		return in_array( $value, [ 'preferred', 'required' ], true ) ? $value : 'preferred';
	}

	/**
	 * Normalize checkbox storage to "1" or "0".
	 *
	 * @param mixed $value Raw submitted value.
	 * @return string
	 */
	private static function sanitize_checkbox_value( $value ): string {
		return ( '1' === (string) $value || 1 === $value || true === $value ) ? '1' : '0';
	}

	/**
	 * Validate login button position.
	 *
	 * @param string $value Raw position.
	 * @return string
	 */
	private static function sanitize_button_position( string $value ): string {
		return in_array( $value, [ 'before', 'after', 'replace' ], true ) ? $value : 'after';
	}

	/**
	 * Validate button style token.
	 *
	 * @param string $value Raw style.
	 * @return string
	 */
	private static function sanitize_button_style( string $value ): string {
		return in_array( $value, [ 'default', 'outline', 'ghost' ], true ) ? $value : 'default';
	}

	/**
	 * Validate the "keep users signed in" mode.
	 *
	 * @since  1.3.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $value Raw mode.
	 * @return string        checkbox|always|never.
	 */
	private static function sanitize_passkey_remember_me( string $value ): string {
		return in_array( $value, [ 'checkbox', 'always', 'never' ], true ) ? $value : 'checkbox';
	}

	/**
	 * Validate WooCommerce My Account placement.
	 *
	 * @param string $value Raw placement.
	 * @return string
	 */
	private static function sanitize_wc_my_account_location( string $value ): string {
		return in_array( $value, [ 'endpoint', 'edit-account' ], true ) ? $value : 'edit-account';
	}

	/**
	 * Validate passkey reminder dismiss behaviour mode.
	 *
	 * @since 1.1.0
	 *
	 * @param string $value Raw mode slug.
	 * @return string
	 */
	private static function sanitize_passkey_reminder_dismiss_mode( string $value ): string {
		return in_array( $value, [ 'until_passkey', 'allow_dismiss' ], true ) ? $value : 'until_passkey';
	}

	/**
	 * Clamp snooze length after a user dismisses the passkey reminder.
	 *
	 * @since 1.1.0
	 *
	 * @param mixed $value            Raw day count.
	 * @param bool  $show_again_enabled Whether re-show after dismiss is enabled.
	 * @return int                     1–365 when re-show is enabled; otherwise stored but ignored at runtime.
	 */
	private static function sanitize_passkey_reminder_dismiss_days( $value, bool $show_again_enabled = false ): int {
		$days = absint( $value );
		if ( ! $show_again_enabled ) {
			return max( 1, min( 365, $days > 0 ? $days : 7 ) );
		}

		return max( 1, min( 365, $days > 0 ? $days : 7 ) );
	}

	/**
	 * Passkey reminder sub-settings controlled by the master enable toggle.
	 *
	 * @since 1.1.0
	 *
	 * @return string[]
	 */
	public static function get_passkey_reminder_sub_field_keys(): array {
		return [
			'passkey_reminder_message',
			'passkey_reminder_show_admin',
			'passkey_reminder_show_wc_account',
			'passkey_reminder_dismiss_mode',
			'passkey_reminder_show_again',
			'passkey_reminder_dismiss_days',
		];
	}

	/**
	 * Whether a passkey reminder settings row should be visible on the General tab.
	 *
	 * Dependency chain:
	 * - All sub-fields require `enable_passkey_reminder`.
	 * - `passkey_reminder_show_again` and `passkey_reminder_dismiss_days` require dismiss mode `allow_dismiss`.
	 * - `passkey_reminder_dismiss_days` additionally requires `passkey_reminder_show_again`.
	 *
	 * @since 1.1.0
	 *
	 * @param string $key Setting key for the settings table row.
	 * @return bool
	 */
	public static function is_passkey_reminder_setting_row_visible( string $key ): bool {
		// Master toggle is always shown when the field is registered.
		if ( 'enable_passkey_reminder' === $key ) {
			return true;
		}

		// Non passkey-reminder fields are unaffected by this helper.
		if ( ! in_array( $key, self::get_passkey_reminder_sub_field_keys(), true ) ) {
			return true;
		}

		// Sub-fields stay hidden until reminders are enabled site-wide.
		if ( '1' !== (string) self::get( 'enable_passkey_reminder', '0' ) ) {
			return false;
		}

		// Dismiss-related options only apply when users may dismiss the notice.
		if ( in_array( $key, [ 'passkey_reminder_show_again', 'passkey_reminder_dismiss_days' ], true ) ) {
			if ( 'allow_dismiss' !== (string) self::get( 'passkey_reminder_dismiss_mode', 'until_passkey' ) ) {
				return false;
			}
		}

		// Day count is only relevant when re-show after dismiss is enabled.
		if ( 'passkey_reminder_dismiss_days' === $key ) {
			if ( '1' !== (string) self::get( 'passkey_reminder_show_again', '0' ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Whether the WooCommerce My Account placement row should be visible.
	 *
	 * @since 1.0.0
	 *
	 * @return bool
	 */
	public static function is_wc_my_account_location_row_visible(): bool {
		return '1' === (string) self::get( 'enable_wc_passkeys_endpoint', '1' );
	}
}

/**
 * Read an Authentry setting by key.
 *
 * @since 1.0.0
 *
 * @param string $key     Setting key.
 * @param mixed  $default Default when missing.
 * @return mixed
 */
function authentry_get( string $key, $default = null ) {
	return Authentry_Settings::get( $key, $default );
}
