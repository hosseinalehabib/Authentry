<?php
/**
 * Login form integration for Authentry.
 *
 * Injects the passkey sign-in button into the WordPress login form.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */
defined( 'ABSPATH' ) || exit;

/**
 * Login form integration class.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Login {

	/**
	 * Register WordPress hooks.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function register_hooks(): void {
		// Respect General → “Show passkey on WordPress login form”; when off, skip every login-screen hook.
		$enabled = authentry_get( 'enable_login_form', '1' );

		if ( '1' !== $enabled ) {
			return;
		}

		// Core only exposes {@see 'login_form'} after the password row; the public script moves this markup for “before / after / replace”.
		add_action( 'login_form', [ $this, 'render_login_button' ], 10 );

		// Expose the chosen layout to CSS (e.g. spacing when the block sits outside #loginform).
		add_filter( 'login_body_class', [ $this, 'filter_login_body_class' ], 10, 2 );
	}

	/**
	 * Append body classes on wp-login.php so styles can target each button-position mode.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param string[] $classes Existing body classes from core.
	 * @param string   $action  Current login route (login, lostpassword, register, …).
	 * @return string[]         Classes with one authentry-position-* entry on the main login screen.
	 */
	public function filter_login_body_class( array $classes, string $action ): array {
		// Only the primary sign-in screen renders #loginform; other actions reuse different markup.
		if ( 'login' !== $action ) {
			return $classes;
		}

		// Mirror the option validated in settings; fall back when the value is unexpected.
		$position = sanitize_text_field( (string) authentry_get( 'button_position', 'after' ) );

		if ( ! in_array( $position, [ 'before', 'after', 'replace' ], true ) ) {
			$position = 'after';
		}

		// Sanitize the suffix so the class token stays safe inside the body attribute.
		$classes[] = 'authentry-position-' . sanitize_html_class( $position );

		return $classes;
	}

	/**
	 * Render the passkey sign-in button on the login form.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function render_login_button(): void {
		$button_text  = authentry_get_button_text();
		$button_style = sanitize_text_field( authentry_get( 'button_style', 'default' ) );
		$show_icon    = '1' === authentry_get( 'show_icon', '1' );
		$redirect_url = esc_url( authentry_get( 'redirect_url', home_url( '/' ) ) );

		// Stored on the root node so authentry-public.js can reposition even if authentryData omits the key.
		$button_position = sanitize_text_field( (string) authentry_get( 'button_position', 'after' ) );
		if ( ! in_array( $button_position, [ 'before', 'after', 'replace' ], true ) ) {
			$button_position = 'after';
		}

		$btn_class = 'authentry-btn';
		if ( 'outline' === $button_style ) {
			$btn_class .= ' authentry-btn--outline';
		} elseif ( 'ghost' === $button_style ) {
			$btn_class .= ' authentry-btn--ghost';
		}

		$args = [
			'label'    => $button_text,
			'style'    => $button_style,
			'redirect' => $redirect_url,
			'class'    => $btn_class,
			'context'  => 'login',
		];

		$html = $this->build_button_html( $args, $show_icon );

		/**
		 * Filter the complete passkey button HTML.
		 *
		 * @since 1.0.0
		 *
		 * @param string $html The rendered HTML.
		 * @param array  $args Button arguments.
		 */
		$html = apply_filters( 'authentry_button_html', $html, $args );

		// “Or” line: after the passkey button when the block leads the form, before it when the block trails the form, omitted in replace mode.
		$divider_markup = authentry_get_login_form_or_divider_markup( $button_position );

		printf(
			'<div class="authentry-login-wrap" id="authentry-login-wrap" data-authentry-button-position="%s">',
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

		echo '<div id="authentry-login-message" role="alert" aria-live="polite"></div>';
		echo '</div>';

		/**
		 * Fires after the login-form passkey block is output (button, optional divider, message).
		 *
		 * Use this to append custom markup; use {@see 'authentry_render_button'} from theme templates
		 * when you want to print the passkey button via the shared renderer.
		 *
		 * @since 1.0.0
		 *
		 * @param array $args Button arguments (label, style, redirect, class, context).
		 */
		do_action( 'authentry_after_login_button', $args );
	}

	/**
	 * Build the passkey button HTML string.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args      Button arguments.
	 * @param  bool  $show_icon Whether to show the passkey icon.
	 * @return string           HTML string.
	 */
	private function build_button_html( array $args, bool $show_icon ): string {
		$icon_svg = '';
		if ( $show_icon ) {
			$icon_svg = authentry_get_sign_in_button_icon_svg();
		}

		return sprintf(
			'<button type="button" class="%s" id="authentry-login-btn" data-redirect="%s" data-context="%s">%s<span class="authentry-btn-text">%s</span><span class="authentry-spinner" aria-hidden="true"></span></button>',
			esc_attr( $args['class'] ),
			esc_attr( $args['redirect'] ),
			esc_attr( $args['context'] ?? 'login' ),
			$icon_svg,
			esc_html( $args['label'] )
		);
	}
}