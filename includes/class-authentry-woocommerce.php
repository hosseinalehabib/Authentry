<?php
/**
 * WooCommerce integration for Authentry.
 *
 * Adds the passkey sign-in button to WooCommerce login and reuses the core
 * registration signup block on the WooCommerce customer registration form.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */
defined( 'ABSPATH' ) || exit;

/**
 * WooCommerce integration class.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_WooCommerce {

	/**
	 * Registration integration used to render the same signup passkey UI as wp-login.php register.
	 *
	 * @since 1.0.0
	 * @var   Authentry_Register
	 */
	private Authentry_Register $register;

	/**
	 * Constructor — receives registration UI / persistence handler for WooCommerce parity with core register.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param Authentry_Register $register Core registration form component (signup markup + user_register handler).
	 */
	public function __construct( Authentry_Register $register ) {
		$this->register = $register;
	}

	/**
	 * Register WordPress hooks.
	 *
	 * Only registers hooks if WooCommerce is active.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return;
		}

		$wc_login    = authentry_get( 'enable_wc_login', '1' );
		$wc_register = authentry_get( 'enable_wc_register', '1' );

		if ( '1' === $wc_login ) {
			add_action( 'woocommerce_login_form_end', [ $this, 'render_wc_login_button' ] );
		}

		if ( '1' === $wc_register ) {
			add_action( 'woocommerce_register_form_end', [ $this, 'render_wc_register_prompt' ] );
		}

		// After WC logs in the user, the redirect is handled by WC itself.
		// We filter the redirect URL to use our setting if it is not the default WC one.
		add_filter( 'woocommerce_login_redirect', [ $this, 'filter_wc_login_redirect' ], 10, 2 );
	}

	/**
	 * Render the passkey button on the WooCommerce login form.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function render_wc_login_button(): void {
		$button_text  = authentry_get_button_text();
		$button_style = sanitize_text_field( authentry_get( 'button_style', 'default' ) );
		$show_icon    = '1' === authentry_get( 'show_icon', '1' );
		$redirect_url = esc_url( authentry_get( 'redirect_url', wc_get_page_permalink( 'myaccount' ) ) );

		// Same General → “Button position” as wp-login.php; the public script reads this attribute on the wrap.
		$button_position = sanitize_text_field( (string) authentry_get( 'button_position', 'after' ) );
		if ( ! in_array( $button_position, [ 'before', 'after', 'replace' ], true ) ) {
			$button_position = 'after';
		}

		$btn_class = 'authentry-btn authentry-btn--wc';
		if ( 'outline' === $button_style ) {
			$btn_class .= ' authentry-btn--outline';
		} elseif ( 'ghost' === $button_style ) {
			$btn_class .= ' authentry-btn--ghost';
		}

		$icon_svg = '';
		if ( $show_icon ) {
			$icon_svg = authentry_get_sign_in_button_icon_svg();
		}

		$args = [
			'label'    => $button_text,
			'style'    => $button_style,
			'redirect' => $redirect_url,
			'class'    => $btn_class,
			'context'  => 'wc-login',
		];

		$html = sprintf(
			'<button type="button" class="%s" id="authentry-wc-login-btn" data-redirect="%s" data-context="wc-login">%s<span class="authentry-btn-text">%s</span><span class="authentry-spinner" aria-hidden="true"></span></button>',
			esc_attr( $btn_class ),
			esc_attr( $redirect_url ),
			$icon_svg,
			esc_html( $button_text )
		);

		$html = apply_filters( 'authentry_button_html', $html, $args );

		$divider_markup = authentry_get_login_form_or_divider_markup( $button_position );

		printf(
			'<div class="authentry-wc-wrap" id="authentry-wc-login-wrap" data-authentry-button-position="%s">',
			esc_attr( $button_position )
		);

		if ( 'before' === $button_position ) {
			echo authentry_kses_passkey_ui_html( $html );
			echo authentry_kses_passkey_ui_html( $divider_markup );
		} elseif ( 'replace' === $button_position ) {
			echo authentry_kses_passkey_ui_html( $html );
		} else {
			echo authentry_kses_passkey_ui_html( $divider_markup );
			echo authentry_kses_passkey_ui_html( $html );
		}

		echo '<div id="authentry-wc-login-message" role="alert" aria-live="polite"></div>';
		echo '</div>';
	}

	/**
	 * Render passkey registration prompt at the end of the WooCommerce register form.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function render_wc_register_prompt(): void {
		// Reuse the exact block from {@see Authentry_Register::render_signup_passkey_ui()} so behaviour matches wp-login.php?action=register.
		$this->register->render_signup_passkey_ui();
	}

	/**
	 * Filter WooCommerce login redirect URL.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string   $redirect The default WC redirect URL.
	 * @param  \WP_User $user     The user logging in.
	 * @return string             Filtered redirect URL.
	 */
	public function filter_wc_login_redirect( string $redirect, \WP_User $user ): string {
		$passkey_flag = get_transient( 'authentry_passkey_login_' . (int) $user->ID );
		if ( '1' !== $passkey_flag ) {
			return $redirect;
		}

		delete_transient( 'authentry_passkey_login_' . (int) $user->ID );

		$custom_redirect = authentry_get( 'redirect_url', '' );
		if ( ! empty( $custom_redirect ) ) {
			return authentry_safe_redirect_url( (string) $custom_redirect, $redirect );
		}

		return $redirect;
	}
}