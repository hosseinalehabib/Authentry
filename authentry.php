<?php
/**
 * Plugin Name:       Authentry
 * Plugin URI:        https://hossein.uk/#projects
 * Description:       Passwordless Login for WordPress. Fast, secure, and modern biometric login with fingerprint, Face ID, Touch ID, Windows Hello, and hardware security keys via WebAuthn.
 * Version:           1.1.1
 * Author:            Hossein
 * Author URI:        https://hossein.uk
 * License:           GPL-2.0+
 * Text Domain:       authentry
 * Domain Path:       /languages
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Tested up to:      7.0
 */

defined( 'ABSPATH' ) || exit;

// Plugin version and path constants.
define( 'AUTHENTRY_VERSION', '1.1.1' );
define( 'AUTHENTRY_PLUGIN_FILE', __FILE__ );
define( 'AUTHENTRY_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'AUTHENTRY_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
define( 'AUTHENTRY_PLUGIN_BASENAME', plugin_basename( __FILE__ ) );

/**
 * Write a debug log line when WP_DEBUG logging is enabled.
 *
 * Never pass challenges, public keys, signatures, session tokens, or full
 * credential IDs in $context. Gated by {@see 'authentry_debug_log'}.
 *
 * @since  1.2.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param  string               $message Human-readable message (no secrets).
 * @param  array<string, mixed> $context Optional structured context (JSON-encoded).
 * @return void
 */
function authentry_log( string $message, array $context = [] ): void {
	/**
	 * Filter whether Authentry writes debug log lines.
	 *
	 * @since 1.2.0
	 *
	 * @param bool $enabled Default: WP_DEBUG && WP_DEBUG_LOG.
	 */
	$enabled = (bool) apply_filters(
		'authentry_debug_log',
		defined( 'WP_DEBUG' ) && WP_DEBUG && defined( 'WP_DEBUG_LOG' ) && WP_DEBUG_LOG
	);

	if ( ! $enabled ) {
		return;
	}

	$suffix = ! empty( $context ) ? ' ' . wp_json_encode( $context ) : '';

	// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Intentional gated debug helper.
	error_log( '[Authentry] ' . $message . $suffix );
}

/**
 * Darken a 6-digit hex colour for hover / pressed states.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param  string $hex    A value accepted by {@see sanitize_hex_color()} (e.g. #2271b1).
 * @param  float  $ratio  Amount to darken, 0–1 (e.g. 0.12 = 12% darker per channel).
 * @return string         6-digit hex with leading #, or fallback #135e96 if input is invalid.
 */
function authentry_darken_hex_color( string $hex, float $ratio = 0.12 ): string {
	// Normalise to a safe hex string from WordPress.
	$clean = sanitize_hex_color( $hex );
	if ( ! $clean || strlen( $clean ) !== 7 || '#' !== $clean[0] ) {
		return '#135e96';
	}

	// Clamp ratio so we never invert the colour.
	$ratio = max( 0.0, min( 1.0, $ratio ) );

	// Parse RGB channels from #RRGGBB.
	$body = substr( $clean, 1, 6 );
	$r    = hexdec( substr( $body, 0, 2 ) );
	$g    = hexdec( substr( $body, 2, 2 ) );
	$b    = hexdec( substr( $body, 4, 2 ) );

	// Multiply each channel toward black.
	$r = (int) max( 0, min( 255, round( $r * ( 1 - $ratio ) ) ) );
	$g = (int) max( 0, min( 255, round( $g * ( 1 - $ratio ) ) ) );
	$b = (int) max( 0, min( 255, round( $b * ( 1 - $ratio ) ) ) );

	return sprintf( '#%02x%02x%02x', $r, $g, $b );
}

/**
 * Register the plugin text domain on init (WordPress 6.7+).
 *
 * On WordPress.org, core also loads language packs from wp-content/languages/plugins/ just in time.
 * This call registers the path for bundled /languages files in the plugin zip.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return void
 */
function authentry_load_textdomain(): void {
	load_plugin_textdomain(
		'authentry',
		false,
		dirname( AUTHENTRY_PLUGIN_BASENAME ) . '/languages'
	);
}

/**
 * Sign-in button label from settings (English default if unset; translate at display when needed).
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return string Sanitized button text.
 */
function authentry_get_button_text(): string {
	return sanitize_text_field(
		(string) authentry_get( 'button_text', 'Sign in with Passkey' )
	);
}

/**
 * Label for controls that enroll a new passkey (signup form, profile, shortcode default).
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return string Sanitized button text from settings.
 */
function authentry_get_register_button_text(): string {
	return sanitize_text_field(
		(string) authentry_get( 'register_button_text', 'Add a passkey' )
	);
}

/**
 * Default role slugs that may register passkeys when the option has never been saved.
 *
 * Core editorial roles are always included. When WooCommerce is active, customer and
 * shop_manager are included so store accounts can enroll passkeys without an admin save.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return string[] Sanitized role slugs that exist on the site.
 */
function authentry_get_default_allowed_roles(): array {
	// Base WordPress roles enabled on a fresh install.
	$roles = [
		'administrator',
		'editor',
		'author',
		'contributor',
		'subscriber',
	];

	// WooCommerce store roles when the plugin is available.
	if ( class_exists( 'WooCommerce' ) ) {
		$roles[] = 'customer';
		$roles[] = 'shop_manager';
	}

	// Drop slugs that are not registered (custom setups, missing WC, etc.).
	$valid = array_keys( wp_roles()->get_names() );

	return array_values( array_intersect( $roles, $valid ) );
}

/**
 * Effective allowed roles for passkey registration (runtime and settings UI).
 *
 * Returns saved choices after the admin saves settings; until then, uses
 * {@see authentry_get_default_allowed_roles()} so WooCommerce roles work without a manual save.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return string[] Role slugs that may register passkeys.
 */
function authentry_get_allowed_roles(): array {
	// null = security settings never saved (or allowed_roles key absent) — use dynamic defaults.
	$saved = Authentry_Settings::get_allowed_roles_raw();

	if ( null === $saved ) {
		return authentry_get_default_allowed_roles();
	}

	if ( ! is_array( $saved ) ) {
		return authentry_get_default_allowed_roles();
	}

	// Explicitly saved empty array means the admin cleared every role — deny all enrollments.
	if ( array() === $saved ) {
		return [];
	}

	return authentry_sanitize_role_slugs( $saved );
}

/**
 * Intersect role slugs with those registered on the site.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param  array $roles Raw role slugs from the database or a form submission.
 * @return string[]     Sanitized role slugs.
 */
function authentry_sanitize_role_slugs( array $roles ): array {
	$valid = array_keys( wp_roles()->get_names() );

	return array_values(
		array_intersect(
			array_map( 'sanitize_text_field', $roles ),
			$valid
		)
	);
}

/**
 * Whether the “require password before first passkey” security setting is enabled.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return bool True when users must complete a password login before their first passkey.
 */
function authentry_is_password_first_required(): bool {
	return '1' === authentry_get( 'require_password_first', '0' );
}

/**
 * Whether a WordPress user has at least one registered passkey.
 *
 * Reads the credentials table and exposes the result via {@see 'authentry_user_has_passkey'}.
 * Cached user meta `authentry_has_passkey` (`1` or `0`) is kept in sync when credentials change.
 *
 * @since  1.1.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param  int $user_id WordPress user ID; defaults to the current user when omitted or zero.
 * @return bool         True when the user has one or more passkeys.
 */
function authentry_user_has_passkey( int $user_id = 0 ): bool {
	if ( $user_id <= 0 ) {
		$user_id = get_current_user_id();
	}

	if ( $user_id <= 0 ) {
		return false;
	}

	// Backfill cached meta for sites upgrading from 1.0.0 without rewriting every account.
	if ( '' === (string) get_user_meta( $user_id, 'authentry_has_passkey', true ) ) {
		Authentry_Auth::sync_user_has_passkey_meta( $user_id );
	}

	$has_passkey = Authentry_Auth::user_has_passkey( $user_id );

	/**
	 * Filter whether a user has registered at least one passkey.
	 *
	 * @since 1.1.0
	 *
	 * @param bool $has_passkey True when credentials exist for the user.
	 * @param int  $user_id     WordPress user ID.
	 */
	return (bool) apply_filters( 'authentry_user_has_passkey', $has_passkey, $user_id );
}

/**
 * Echo the passkey setup reminder for the current or specified user.
 *
 * Wrapper for {@see 'authentry_render_passkey_reminder'}. Use in theme templates or custom account panels.
 *
 * @since  1.1.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param array<string, mixed> $args Optional arguments; see {@see Authentry_Passkey_Reminder::render_reminder()}.
 * @return void
 */
function authentry_render_passkey_reminder( array $args = [] ): void {
	/**
	 * Render the passkey setup reminder markup.
	 *
	 * @since 1.1.0
	 *
	 * @param array<string, mixed> $args Render arguments.
	 */
	do_action( 'authentry_render_passkey_reminder', $args );
}

/**
 * Return passkey setup reminder HTML without echoing it.
 *
 * @since  1.1.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param array<string, mixed> $args Optional arguments; see {@see Authentry_Passkey_Reminder::render_reminder()}.
 * @return string Empty string when no reminder should display.
 */
function authentry_get_passkey_reminder_html( array $args = [] ): string {
	ob_start();
	authentry_render_passkey_reminder( $args );
	return (string) ob_get_clean();
}

/**
 * Wrap translated UI copy in <strong> for passkey login hints (escaped; paired with JS allowlist).
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param  string $text Plain hint sentence.
 * @return string       HTML with a single strong element.
 */
function authentry_message_strong( string $text ): string {
	return '<strong>' . esc_html( $text ) . '</strong>';
}

/**
 * Bold “clear username and use passkey only” hint shown when usernameless login is enabled.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param  bool $sign_in_variant When true, uses the “sign in with your passkey only” wording.
 * @return string                Safe HTML fragment.
 */
function authentry_passkey_clear_username_hint_html( bool $sign_in_variant = false ): string {
	if ( $sign_in_variant ) {
		return authentry_message_strong(
			__( 'clear the username field and sign in with your passkey only', 'authentry' )
		);
	}

	return authentry_message_strong(
		__( 'clear the username field and use your passkey only', 'authentry' )
	);
}

/**
 * Restrict a redirect URL to the current site (blocks open redirects via filters).
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param  string $url      Candidate redirect URL.
 * @param  string $fallback URL used when validation fails.
 * @return string            Safe redirect target.
 */
function authentry_safe_redirect_url( string $url, string $fallback = '' ): string {
	if ( '' === $fallback ) {
		$fallback = home_url( '/' );
	}

	$url = esc_url_raw( $url );
	if ( '' === $url ) {
		return $fallback;
	}

	$validated = wp_validate_redirect( $url, $fallback );

	return is_string( $validated ) && '' !== $validated ? $validated : $fallback;
}

/**
 * Inline SVG fingerprint icon for “Sign in with Passkey” style buttons.
 *
 * Markup is static; use where other passkey button HTML is built (login, shortcode, WooCommerce).
 * `fill="currentColor"` inherits the button’s text colour.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return string SVG element HTML (trusted plugin output only).
 */
function authentry_get_sign_in_button_icon_svg(): string {
	// Fingerprint paths (Bootstrap Icons–style); viewBox 0 0 16 16, displayed at 20×20 to match prior icon size.
	return '<svg class="authentry-icon" xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true" focusable="false"><path d="M8.06 6.5a.5.5 0 0 1 .5.5v.776a11.5 11.5 0 0 1-.552 3.519l-1.331 4.14a.5.5 0 0 1-.952-.305l1.33-4.141a10.5 10.5 0 0 0 .504-3.213V7a.5.5 0 0 1 .5-.5Z"/><path d="M6.06 7a2 2 0 1 1 4 0 .5.5 0 1 1-1 0 1 1 0 1 0-2 0v.332q0 .613-.066 1.221A.5.5 0 0 1 6 8.447q.06-.555.06-1.115zm3.509 1a.5.5 0 0 1 .487.513 11.5 11.5 0 0 1-.587 3.339l-1.266 3.8a.5.5 0 0 1-.949-.317l1.267-3.8a10.5 10.5 0 0 0 .535-3.048A.5.5 0 0 1 9.569 8m-3.356 2.115a.5.5 0 0 1 .33.626L5.24 14.939a.5.5 0 1 1-.955-.296l1.303-4.199a.5.5 0 0 1 .625-.329"/><path d="M4.759 5.833A3.501 3.501 0 0 1 11.559 7a.5.5 0 0 1-1 0 2.5 2.5 0 0 0-4.857-.833.5.5 0 1 1-.943-.334m.3 1.67a.5.5 0 0 1 .449.546 10.7 10.7 0 0 1-.4 2.031l-1.222 4.072a.5.5 0 1 1-.958-.287L4.15 9.793a9.7 9.7 0 0 0 .363-1.842.5.5 0 0 1 .546-.449Zm6 .647a.5.5 0 0 1 .5.5c0 1.28-.213 2.552-.632 3.762l-1.09 3.145a.5.5 0 0 1-.944-.327l1.089-3.145c.382-1.105.578-2.266.578-3.435a.5.5 0 0 1 .5-.5Z"/><path d="M3.902 4.222a5 5 0 0 1 5.202-2.113.5.5 0 0 1-.208.979 4 4 0 0 0-4.163 1.69.5.5 0 0 1-.831-.556m6.72-.955a.5.5 0 0 1 .705-.052A4.99 4.99 0 0 1 13.059 7v1.5a.5.5 0 1 1-1 0V7a3.99 3.99 0 0 0-1.386-3.028.5.5 0 0 1-.051-.705M3.68 5.842a.5.5 0 0 1 .422.568q-.044.289-.044.59c0 .71-.1 1.417-.298 2.1l-1.14 3.923a.5.5 0 1 1-.96-.279L2.8 8.821A6.5 6.5 0 0 0 3.058 7q0-.375.054-.736a.5.5 0 0 1 .568-.422m8.882 3.66a.5.5 0 0 1 .456.54c-.084 1-.298 1.986-.64 2.934l-.744 2.068a.5.5 0 0 1-.941-.338l.745-2.07a10.5 10.5 0 0 0 .584-2.678.5.5 0 0 1 .54-.456"/><path d="M4.81 1.37A6.5 6.5 0 0 1 14.56 7a.5.5 0 0 1-1 0 5.5 5.5 0 0 0-8.25-4.765.5.5 0 0 1-.5-.865m-.89 1.257a.5.5 0 0 1 .04.706A5.48 5.48 0 0 0 2.56 7a.5.5 0 0 1-1 0c0-1.664.626-3.184 1.655-4.333a.5.5 0 0 1 .706-.04ZM1.915 8.02a.5.5 0 0 1 .346.616l-.779 2.767a.5.5 0 1 1-.962-.27l.778-2.767a.5.5 0 0 1 .617-.346m12.15.481a.5.5 0 0 1 .49.51c-.03 1.499-.161 3.025-.727 4.533l-.07.187a.5.5 0 0 1-.936-.351l.07-.187c.506-1.35.634-2.74.663-4.202a.5.5 0 0 1 .51-.49"/></svg>';
}

/**
 * Inline SVG for “Add a passkey” enrollment buttons (register shortcode), distinct from sign-in fingerprint.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return string SVG element HTML (trusted plugin output only).
 */
function authentry_get_enroll_passkey_button_icon_svg(): string {
	// Person outline plus checkmark; stroke uses currentColor for button text colour.
	return '<svg class="authentry-icon" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="20" height="20" aria-hidden="true" focusable="false"><circle cx="8" cy="8" r="4" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8 14c-4 0-6 2-6 3v1h12v-1c0-1-2-3-6-3z" fill="none" stroke="currentColor" stroke-width="2"/><path d="M15 11l2 2 4-4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
}

/**
 * “Or” divider between passkey sign-in and the username/password path on bundled login forms.
 *
 * Omitted when General → Button position is “Replace password field” so the block stays passkey-only until the user reveals the password row.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param  string $button_position Raw option: before, after, or replace.
 * @return string                   HTML for the divider, or an empty string in replace mode.
 */
function authentry_get_login_form_or_divider_markup( string $button_position ): string {
	// Normalise to the same three keys validated in settings so unknown values still show the divider.
	$button_position = sanitize_text_field( $button_position );
	if ( ! in_array( $button_position, [ 'before', 'after', 'replace' ], true ) ) {
		$button_position = 'after';
	}
	// Replace mode hides the separator entirely (no “or” between a hidden password row and passkey).
	if ( 'replace' === $button_position ) {
		return '';
	}
	// Translated label is escaped for safe text inside the span.
	return '<div class="authentry-divider"><span>' . esc_html__( 'or', 'authentry' ) . '</span></div>';
}

/**
 * CSS selectors for username/email fields on custom login forms (used by public JS).
 *
 * Themes and plugins append selectors via {@see 'authentry_login_username_selectors'}.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return string[] Non-empty list of valid querySelector strings.
 */
function authentry_get_login_username_selectors(): array {
	$default = [
		'#user_login',
		'input[name="username"]',
		'input[name="email"]',
	];

	/**
	 * Filter CSS selectors used to read the username or email before passkey sign-in.
	 *
	 * @since 1.0.0
	 *
	 * @param string[] $selectors Default selectors (first match wins).
	 */
	$selectors = apply_filters( 'authentry_login_username_selectors', $default );

	if ( ! is_array( $selectors ) ) {
		return $default;
	}

	$sanitized = [];
	foreach ( $selectors as $selector ) {
		$selector = is_string( $selector ) ? trim( $selector ) : '';
		if ( '' !== $selector ) {
			$sanitized[] = $selector;
		}
	}

	return ! empty( $sanitized ) ? array_values( $sanitized ) : $default;
}

/**
 * Allowed HTML for passkey UI fragments built by the plugin (buttons, wrappers, inline SVG icons).
 *
 * @since  1.1.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return array<string, array<string, bool>> wp_kses() allowed tags map.
 */
function authentry_get_passkey_ui_allowed_html(): array {
	$allowed = [
		'div'    => [
			'class'                    => true,
			'id'                       => true,
			'role'                     => true,
			'aria-live'                => true,
			'data-authentry-button-position' => true,
			'data-authentry-register-shortcode' => true,
			'data-reload'                => true,
		],
		'span'   => [
			'class'       => true,
			'aria-hidden' => true,
		],
		'button' => [
			'type'          => true,
			'class'         => true,
			'id'            => true,
			'data-redirect' => true,
			'data-context'  => true,
		],
		'a'      => [
			'class' => true,
			'href'  => true,
			'id'    => true,
		],
		'p'      => [
			'class' => true,
		],
		'svg'    => [
			'class'       => true,
			'xmlns'       => true,
			'width'       => true,
			'height'      => true,
			'viewBox'     => true,
			'fill'        => true,
			'aria-hidden' => true,
			'focusable'   => true,
		],
		'path'   => [
			'd'               => true,
			'fill'            => true,
			'stroke'          => true,
			'stroke-width'    => true,
			'stroke-linecap'  => true,
			'stroke-linejoin' => true,
		],
		'circle' => [
			'cx'            => true,
			'cy'            => true,
			'r'             => true,
			'fill'          => true,
			'stroke'        => true,
			'stroke-width'  => true,
		],
	];

	return $allowed;
}

/**
 * Sanitize passkey UI HTML at output time (after filters may modify markup).
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param string $html Raw HTML from plugin templates.
 * @return string      Sanitized HTML safe for echo.
 */
function authentry_kses_passkey_ui_html( string $html ): string {
	return wp_kses( $html, authentry_get_passkey_ui_allowed_html() );
}

/**
 * Autoloader for Authentry classes.
 *
 * Maps class names to file paths using a simple naming convention.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param  string $class_name The fully-qualified class name.
 * @return void
 */
function authentry_autoloader( string $class_name ): void {
    // Only handle our classes.
    if ( strpos( $class_name, 'Authentry' ) !== 0 ) {
        return;
    }

    // Convert class name to file name.
    $file_name = 'class-' . strtolower( str_replace( '_', '-', $class_name ) ) . '.php';
    $file_path = AUTHENTRY_PLUGIN_DIR . 'includes/' . $file_name;

    if ( file_exists( $file_path ) ) {
        require_once $file_path;
    }
}
spl_autoload_register( 'authentry_autoloader' );

/**
 * Activation hook callback.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param  bool $network_wide Whether the plugin is network-activated.
 * @return void
 */
function authentry_activate( $network_wide = false ): void {
	require_once AUTHENTRY_PLUGIN_DIR . 'includes/class-authentry-settings.php';
	require_once AUTHENTRY_PLUGIN_DIR . 'includes/class-authentry-installer.php';
	$installer = new Authentry_Installer();
	$installer->activate( (bool) $network_wide );
}
register_activation_hook( __FILE__, 'authentry_activate' );

/**
 * Deactivation hook callback.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return void
 */
function authentry_deactivate(): void {
	require_once AUTHENTRY_PLUGIN_DIR . 'includes/class-authentry-installer.php';
	$installer = new Authentry_Installer();
	$installer->deactivate();
}
register_deactivation_hook( __FILE__, 'authentry_deactivate' );

/**
 * Run pending DB migrations early on every request (cheap no-op when current).
 *
 * @since  1.2.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return void
 */
function authentry_maybe_upgrade(): void {
	require_once AUTHENTRY_PLUGIN_DIR . 'includes/class-authentry-installer.php';
	Authentry_Installer::maybe_upgrade();
}
add_action( 'plugins_loaded', 'authentry_maybe_upgrade', 5 );

/**
 * Create Authentry tables when a new multisite blog is initialized.
 *
 * @since  1.2.0
 * @author Hossein <hi@hossein.uk>
 *
 * @param  \WP_Site $new_site Newly created site.
 * @return void
 */
function authentry_on_initialize_site( $new_site ): void {
	require_once AUTHENTRY_PLUGIN_DIR . 'includes/class-authentry-settings.php';
	require_once AUTHENTRY_PLUGIN_DIR . 'includes/class-authentry-installer.php';
	Authentry_Installer::on_initialize_site( $new_site );
}
add_action( 'wp_initialize_site', 'authentry_on_initialize_site', 10, 1 );

/**
 * Bootstrap the plugin on init (after translations may load).
 *
 * Wires all dependencies manually (DI pattern) and initialises the core class.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return void
 */
function authentry_init(): void {
    // Grouped settings (must load before admin registers settings).
    require_once AUTHENTRY_PLUGIN_DIR . 'includes/class-authentry-settings.php';

    // Load all class files explicitly (autoloader covers most, but let's be safe).
    $includes = [
        'class-authentry-installer.php',
        'class-authentry-cbor.php',
        'class-authentry-crypto.php',
        'class-authentry-auth.php',
        'class-authentry-api.php',
        'class-authentry-admin.php',
        'class-authentry-profile.php',
        'class-authentry-login.php',
        'class-authentry-register.php',
        'class-authentry-woocommerce.php',
        'class-authentry-shortcode.php',
        'class-authentry-passkey-reminder.php',
        'class-authentry.php',
    ];

    foreach ( $includes as $file ) {
        $path = AUTHENTRY_PLUGIN_DIR . 'includes/' . $file;
        if ( file_exists( $path ) ) {
            require_once $path;
        }
    }

    // Wire dependencies.
    $cbor   = new Authentry_CBOR();
    $crypto = new Authentry_Crypto();
    $auth   = new Authentry_Auth( $cbor, $crypto );
    $api    = new Authentry_API( $auth );
    $admin       = new Authentry_Admin();
    $profile     = new Authentry_Profile( $auth );
    $login       = new Authentry_Login();
    $register    = new Authentry_Register( $auth );
    $woocommerce = new Authentry_WooCommerce( $register );
    $shortcode   = new Authentry_Shortcode( $auth );
    $reminder    = new Authentry_Passkey_Reminder();

    // Bootstrap core.
    $plugin = new Authentry(
        $auth,
        $api,
        $admin,
        $profile,
        $login,
        $register,
        $woocommerce,
        $shortcode,
        $reminder
    );

    $plugin->run();
}
add_action( 'init', 'authentry_load_textdomain', 0 );
add_action( 'init', 'authentry_init', 1 );