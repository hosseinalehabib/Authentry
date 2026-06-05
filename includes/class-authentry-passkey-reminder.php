<?php
/**
 * Passkey setup reminder notices for users without registered credentials.
 *
 * @package Authentry
 * @since   1.1.0
 */

defined( 'ABSPATH' ) || exit;

/**
 * Shows configurable reminders in wp-admin, WooCommerce My Account, and via developer hooks.
 *
 * @since 1.1.0
 */
class Authentry_Passkey_Reminder {

	/**
	 * User meta key storing whether the user dismissed the built-in reminder (legacy).
	 */
	public const DISMISS_USER_META = 'authentry_passkey_reminder_dismissed';

	/**
	 * User meta key storing the Unix timestamp when the user last dismissed the reminder.
	 */
	public const DISMISS_AT_USER_META = 'authentry_passkey_reminder_dismissed_at';

	/**
	 * Query arg used to dismiss the reminder via a nonce-protected link.
	 */
	public const DISMISS_QUERY_ARG = 'authentry_dismiss_passkey_reminder';

	/**
	 * Register WordPress hooks.
	 *
	 * @since 1.1.0
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		// Handle dismiss links before notices render.
		add_action( 'admin_init', [ $this, 'maybe_handle_dismiss_request' ] );
		add_action( 'init', [ $this, 'maybe_handle_dismiss_request' ] );

		// Developers can place the same reminder UI anywhere with do_action( 'authentry_render_passkey_reminder', $args ).
		add_action( 'authentry_render_passkey_reminder', [ $this, 'render_reminder_action' ], 10, 1 );

		if ( ! $this->is_reminder_enabled() ) {
			return;
		}

		if ( $this->is_admin_reminder_enabled() ) {
			add_action( 'admin_notices', [ $this, 'render_admin_reminder_notice' ] );
		}

		if ( $this->is_wc_account_reminder_enabled() && class_exists( 'WooCommerce' ) ) {
			// Render above endpoint content so the reminder appears on every My Account tab.
			add_action( 'woocommerce_account_content', [ $this, 'render_wc_account_reminder' ], 6 );
		}
	}

	/**
	 * Whether the passkey reminder feature is turned on in settings.
	 *
	 * @since 1.1.0
	 *
	 * @return bool
	 */
	private function is_reminder_enabled(): bool {
		return '1' === authentry_get( 'enable_passkey_reminder', '0' );
	}

	/**
	 * Whether reminders should appear in wp-admin.
	 *
	 * @since 1.1.0
	 *
	 * @return bool
	 */
	private function is_admin_reminder_enabled(): bool {
		return '1' === authentry_get( 'passkey_reminder_show_admin', '1' );
	}

	/**
	 * Whether reminders should appear inside WooCommerce My Account.
	 *
	 * @since 1.1.0
	 *
	 * @return bool
	 */
	private function is_wc_account_reminder_enabled(): bool {
		return '1' === authentry_get( 'passkey_reminder_show_wc_account', '1' );
	}

	/**
	 * Action callback for {@see 'authentry_render_passkey_reminder'}.
	 *
	 * @since 1.1.0
	 *
	 * @param mixed $args Optional render arguments.
	 * @return void
	 */
	public function render_reminder_action( $args ): void {
		$this->render_reminder( is_array( $args ) ? $args : [] );
	}

	/**
	 * Echo the passkey reminder when eligibility checks pass.
	 *
	 * @since 1.1.0
	 *
	 * @param array<string, mixed> $args {
	 *     Optional render arguments.
	 *
	 *     @type int    $user_id           Target user ID; defaults to the current user.
	 *     @type string $context           Markup context: admin, woocommerce, or panel.
	 *     @type bool   $force             Skip the global enable setting when true.
	 *     @type bool   $show_dismiss      Show the dismiss link. Default true.
	 *     @type bool   $show_profile_link Show the profile link. Default true.
	 * }
	 * @return void
	 */
	public function render_reminder( array $args = [] ): void {
		$html = $this->get_reminder_html( $args );
		if ( '' === $html ) {
			return;
		}

		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built with escaped fragments in get_reminder_html().
		echo $html;
	}

	/**
	 * Build reminder HTML for echoing or returning to callers.
	 *
	 * @since 1.1.0
	 *
	 * @param array<string, mixed> $args See {@see render_reminder()}.
	 * @return string Empty string when nothing should display.
	 */
	public function get_reminder_html( array $args = [] ): string {
		$user_id = isset( $args['user_id'] ) ? absint( $args['user_id'] ) : get_current_user_id();
		$force   = ! empty( $args['force'] );

		if ( ! $force && ! $this->is_reminder_enabled() ) {
			return '';
		}

		if ( $user_id <= 0 || ! $this->should_show_reminder_for_user( $user_id, $args ) ) {
			return '';
		}

		$context           = isset( $args['context'] ) ? sanitize_key( (string) $args['context'] ) : 'panel';
		$show_dismiss      = ( ! array_key_exists( 'show_dismiss', $args ) || ! empty( $args['show_dismiss'] ) ) && $this->is_dismiss_allowed();
		$show_profile_link = ! array_key_exists( 'show_profile_link', $args ) || ! empty( $args['show_profile_link'] );

		$message     = $this->get_reminder_message();
		$profile_url = $show_profile_link ? $this->get_profile_url_for_user( $user_id, $context ) : '';
		$dismiss_url = $show_dismiss ? $this->get_dismiss_url_for_user( $user_id ) : '';

		if ( 'admin' === $context ) {
			return $this->build_admin_notice_html( $message, $profile_url, $dismiss_url );
		}

		if ( 'woocommerce' === $context && function_exists( 'wc_print_notice' ) ) {
			return $this->build_wc_notice_html( $message, $profile_url, $dismiss_url );
		}

		return $this->build_panel_notice_html( $message, $profile_url, $dismiss_url, $context );
	}

	/**
	 * Render the wp-admin reminder for eligible users without passkeys.
	 *
	 * @since 1.1.0
	 *
	 * @return void
	 */
	public function render_admin_reminder_notice(): void {
		$this->render_reminder(
			[
				'context' => 'admin',
			]
		);
	}

	/**
	 * Render the reminder at the top of the WooCommerce My Account content panel.
	 *
	 * Hooked to {@see 'woocommerce_account_content'} so it appears on every account endpoint
	 * (Dashboard, Orders, Downloads, Account details, passkeys, and third-party tabs).
	 *
	 * @since 1.1.0
	 *
	 * @return void
	 */
	public function render_wc_account_reminder(): void {
		if ( ! function_exists( 'is_account_page' ) || ! is_account_page() || ! is_user_logged_in() ) {
			return;
		}

		$this->render_reminder(
			[
				'context' => 'woocommerce',
				'user_id' => get_current_user_id(),
			]
		);
	}

	/**
	 * Process a dismiss request from the reminder notice link.
	 *
	 * @since 1.1.0
	 *
	 * @return void
	 */
	public function maybe_handle_dismiss_request(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- verified below.
		if ( ! isset( $_GET[ self::DISMISS_QUERY_ARG ] ) ) {
			return;
		}

		$user_id = get_current_user_id();
		if ( $user_id <= 0 ) {
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- verified on next line.
		$nonce = isset( $_GET['_wpnonce'] ) ? sanitize_text_field( wp_unslash( $_GET['_wpnonce'] ) ) : '';
		if ( ! wp_verify_nonce( $nonce, 'authentry_dismiss_passkey_reminder_' . $user_id ) ) {
			return;
		}

		if ( ! $this->is_dismiss_allowed() ) {
			return;
		}

		update_user_meta( $user_id, self::DISMISS_AT_USER_META, time() );
		delete_user_meta( $user_id, self::DISMISS_USER_META );

		$redirect = wp_get_referer();
		if ( ! is_string( $redirect ) || '' === $redirect ) {
			$redirect = is_admin() ? admin_url() : home_url( '/' );
		}

		wp_safe_redirect( remove_query_arg( [ self::DISMISS_QUERY_ARG, '_wpnonce' ], $redirect ) );
		exit;
	}

	/**
	 * Decide whether a user should see the built-in reminder.
	 *
	 * @since 1.1.0
	 *
	 * @param int                  $user_id WordPress user ID.
	 * @param array<string, mixed> $args    Render arguments.
	 * @return bool
	 */
	private function should_show_reminder_for_user( int $user_id, array $args = [] ): bool {
		if ( authentry_user_has_passkey( $user_id ) ) {
			return false;
		}

		if ( $this->is_user_dismissal_blocking_reminder( $user_id ) ) {
			return false;
		}

		if ( ! $this->user_may_register_passkeys( $user_id ) ) {
			return false;
		}

		/**
		 * Filter whether the built-in passkey setup reminder should display for a user.
		 *
		 * @since 1.1.0
		 *
		 * @param bool                 $show    Default true when other checks pass.
		 * @param int                  $user_id WordPress user ID.
		 * @param array<string, mixed> $args    Render arguments passed to the reminder renderer.
		 */
		return (bool) apply_filters( 'authentry_show_passkey_reminder', true, $user_id, $args );
	}

	/**
	 * Whether users may dismiss the reminder according to plugin settings.
	 *
	 * @since 1.1.0
	 *
	 * @return bool
	 */
	private function is_dismiss_allowed(): bool {
		return 'allow_dismiss' === $this->get_dismiss_mode();
	}

	/**
	 * Configured dismiss behaviour mode.
	 *
	 * @since 1.1.0
	 *
	 * @return string `until_passkey` or `allow_dismiss`.
	 */
	private function get_dismiss_mode(): string {
		$mode = sanitize_key( (string) authentry_get( 'passkey_reminder_dismiss_mode', 'until_passkey' ) );

		return in_array( $mode, [ 'until_passkey', 'allow_dismiss' ], true ) ? $mode : 'until_passkey';
	}

	/**
	 * Number of days to wait before showing a dismissed reminder again.
	 *
	 * @since 1.1.0
	 *
	 * @return int 0 means hide until a passkey is added.
	 */
	private function get_dismiss_days(): int {
		if ( '1' !== (string) authentry_get( 'passkey_reminder_show_again', '0' ) ) {
			return 0;
		}

		return max( 1, min( 365, absint( authentry_get( 'passkey_reminder_dismiss_days', 7 ) ) ) );
	}

	/**
	 * Whether a previous dismiss should currently hide the reminder.
	 *
	 * @since 1.1.0
	 *
	 * @param int $user_id WordPress user ID.
	 * @return bool
	 */
	private function is_user_dismissal_blocking_reminder( int $user_id ): bool {
		if ( ! $this->is_dismiss_allowed() ) {
			return false;
		}

		$dismissed_at = get_user_meta( $user_id, self::DISMISS_AT_USER_META, true );

		if ( ( '' === $dismissed_at || ! is_numeric( $dismissed_at ) ) && '1' === get_user_meta( $user_id, self::DISMISS_USER_META, true ) ) {
			return true;
		}

		if ( '' === $dismissed_at || ! is_numeric( $dismissed_at ) ) {
			return false;
		}

		$days = $this->get_dismiss_days();
		if ( 0 === $days ) {
			return true;
		}

		$elapsed = time() - (int) $dismissed_at;
		if ( $elapsed >= ( $days * DAY_IN_SECONDS ) ) {
			delete_user_meta( $user_id, self::DISMISS_AT_USER_META );
			delete_user_meta( $user_id, self::DISMISS_USER_META );
			return false;
		}

		return true;
	}

	/**
	 * Whether the user's role is allowed to register passkeys on this site.
	 *
	 * @since 1.1.0
	 *
	 * @param int $user_id WordPress user ID.
	 * @return bool
	 */
	private function user_may_register_passkeys( int $user_id ): bool {
		$user = get_userdata( $user_id );
		if ( ! $user instanceof \WP_User ) {
			return false;
		}

		$allowed_roles = authentry_get_allowed_roles();
		if ( empty( $allowed_roles ) ) {
			return false;
		}

		return (bool) array_intersect( (array) $user->roles, $allowed_roles );
	}

	/**
	 * Reminder copy from settings (sanitized plain text).
	 *
	 * @since 1.1.0
	 *
	 * @return string
	 */
	private function get_reminder_message(): string {
		$default = __( 'You have not registered a passkey yet. Add one from your profile to sign in faster and more securely without a password.', 'authentry' );

		return sanitize_textarea_field(
			(string) authentry_get( 'passkey_reminder_message', $default )
		);
	}

	/**
	 * Profile or account URL where the user can add a passkey.
	 *
	 * Admin notices link to profile.php. WooCommerce frontend notices link to the
	 * My Account passkeys endpoint (/passkeys/) when that placement is enabled,
	 * otherwise to Account details where passkeys are embedded.
	 *
	 * @since 1.1.0
	 *
	 * @param int    $user_id WordPress user ID.
	 * @param string $context Reminder render context: admin, woocommerce, or panel.
	 * @return string Empty when no suitable URL is available.
	 */
	private function get_profile_url_for_user( int $user_id, string $context = 'panel' ): string {
		if ( $user_id <= 0 ) {
			return '';
		}

		$url = '';

		// wp-admin notices always send users to the WordPress profile screen.
		if ( 'admin' === $context ) {
			$url = get_edit_profile_url( $user_id );
		} elseif ( 'woocommerce' === $context ) {
			// WooCommerce My Account reminders use the storefront passkeys destination.
			$url = $this->get_wc_passkeys_reminder_url();
		} elseif ( class_exists( 'WooCommerce' ) && function_exists( 'wc_get_page_permalink' ) ) {
			// Custom panel placements prefer WooCommerce when available.
			$url = $this->get_wc_passkeys_reminder_url();
		}

		// Fall back to the core profile screen when WooCommerce is inactive or URL resolution failed.
		if ( '' === $url ) {
			$url = get_edit_profile_url( $user_id );
		}

		/**
		 * Filter the profile URL linked from the passkey setup reminder.
		 *
		 * @since 1.1.0
		 *
		 * @param string $url     Resolved profile or account URL.
		 * @param int    $user_id WordPress user ID.
		 * @param string $context Reminder render context passed to {@see get_reminder_html()}.
		 */
		$url = apply_filters( 'authentry_passkey_reminder_profile_url', $url, $user_id, $context );

		return is_string( $url ) ? esc_url_raw( $url ) : '';
	}

	/**
	 * WooCommerce My Account URL where a customer can register a passkey.
	 *
	 * Uses the dedicated /passkeys/ endpoint when placement is "endpoint"; otherwise
	 * links to Account details (edit profile) where passkeys are embedded.
	 *
	 * @since 1.1.0
	 *
	 * @return string Empty when WooCommerce account URL helpers are unavailable.
	 */
	private function get_wc_passkeys_reminder_url(): string {
		if ( ! class_exists( 'WooCommerce' ) || ! function_exists( 'wc_get_page_permalink' ) ) {
			return '';
		}

		$account_url = wc_get_page_permalink( 'myaccount' );
		if ( ! is_string( $account_url ) || '' === $account_url ) {
			return '';
		}

		$location = sanitize_key( (string) authentry_get( 'wc_my_account_location', 'edit-account' ) );

		// Dedicated Security Keys endpoint: /my-account/passkeys/.
		if ( 'endpoint' === $location && function_exists( 'wc_get_account_endpoint_url' ) ) {
			return (string) wc_get_account_endpoint_url( 'passkeys', '', $account_url );
		}

		// Embedded passkeys on the Account details screen.
		if ( function_exists( 'wc_get_endpoint_url' ) ) {
			return (string) wc_get_endpoint_url( 'edit-account', '', $account_url );
		}

		return '';
	}

	/**
	 * Nonce-protected URL that dismisses the reminder for a user.
	 *
	 * @since 1.1.0
	 *
	 * @param int $user_id WordPress user ID.
	 * @return string Empty when the user id is invalid.
	 */
	private function get_dismiss_url_for_user( int $user_id ): string {
		if ( $user_id <= 0 ) {
			return '';
		}

		return wp_nonce_url(
			add_query_arg( self::DISMISS_QUERY_ARG, '1' ),
			'authentry_dismiss_passkey_reminder_' . $user_id
		);
	}

	/**
	 * Build wp-admin notice markup.
	 *
	 * @since 1.1.0
	 *
	 * @param string $message     Plain reminder text.
	 * @param string $profile_url Profile URL or empty string.
	 * @param string $dismiss_url Dismiss URL or empty string.
	 * @return string
	 */
	private function build_admin_notice_html( string $message, string $profile_url, string $dismiss_url ): string {
		$links = $this->build_action_links_html( $profile_url, $dismiss_url, 'authentry-passkey-reminder-notice__dismiss' );

		return sprintf(
			'<div class="notice notice-info authentry-passkey-reminder-notice"><p class="authentry-passkey-reminder-notice__text">%1$s %2$s</p></div>',
			esc_html( $message ),
			$links
		);
	}

	/**
	 * Build WooCommerce My Account notice markup.
	 *
	 * @since 1.1.0
	 *
	 * @param string $message     Plain reminder text.
	 * @param string $profile_url Profile URL or empty string.
	 * @param string $dismiss_url Dismiss URL or empty string.
	 * @return string
	 */
	private function build_wc_notice_html( string $message, string $profile_url, string $dismiss_url ): string {
		$links = $this->build_action_links_html( $profile_url, $dismiss_url, 'authentry-passkey-reminder-panel__dismiss' );

		return sprintf(
			'<div class="woocommerce-info authentry-passkey-reminder-panel authentry-passkey-reminder-panel--woocommerce" role="status">%1$s %2$s</div>',
			esc_html( $message ),
			$links
		);
	}

	/**
	 * Build generic panel markup for custom developer placements.
	 *
	 * @since 1.1.0
	 *
	 * @param string $message     Plain reminder text.
	 * @param string $profile_url Profile URL or empty string.
	 * @param string $dismiss_url Dismiss URL or empty string.
	 * @param string $context     Sanitized context slug for BEM modifier class.
	 * @return string
	 */
	private function build_panel_notice_html( string $message, string $profile_url, string $dismiss_url, string $context ): string {
		$links = $this->build_action_links_html( $profile_url, $dismiss_url, 'authentry-passkey-reminder-panel__dismiss' );

		return sprintf(
			'<div class="authentry-passkey-reminder-panel authentry-passkey-reminder-panel--%1$s" role="status"><p class="authentry-passkey-reminder-panel__text">%2$s %3$s</p></div>',
			esc_attr( $context ),
			esc_html( $message ),
			$links
		);
	}

	/**
	 * Build profile and dismiss action links for reminder output.
	 *
	 * @since 1.1.0
	 *
	 * @param string $profile_url  Profile URL or empty string.
	 * @param string $dismiss_url  Dismiss URL or empty string.
	 * @param string $dismiss_class CSS class for the dismiss anchor.
	 * @return string Safe HTML fragment.
	 */
	private function build_action_links_html( string $profile_url, string $dismiss_url, string $dismiss_class ): string {
		$parts = [];

		if ( '' !== $profile_url ) {
			$parts[] = sprintf(
				'<a class="authentry-passkey-reminder-panel__link" href="%1$s">%2$s</a>',
				esc_url( $profile_url ),
				esc_html__( 'Add a passkey now', 'authentry' )
			);
		}

		if ( '' !== $dismiss_url ) {
			$parts[] = sprintf(
				'<a class="%1$s" href="%2$s">%3$s</a>',
				esc_attr( $dismiss_class ),
				esc_url( $dismiss_url ),
				esc_html__( 'Dismiss', 'authentry' )
			);
		}

		return implode( ' ', $parts );
	}
}
