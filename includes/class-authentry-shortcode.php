<?php
/**
 * Shortcode handler for Authentry.
 *
 * Registers login, passkey-registration, and passkey-management shortcodes.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */
defined( 'ABSPATH' ) || exit;

/**
 * Shortcode class.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Shortcode {

	/**
	 * WebAuthn / storage logic (used to mirror profile eligibility rules).
	 *
	 * @since 1.0.0
	 * @var   Authentry_Auth
	 */
	private Authentry_Auth $auth;

	/**
	 * Lazy-loaded profile markup renderer for the manage shortcode.
	 *
	 * @since 1.2.0
	 * @var Authentry_Profile_Markup|null
	 */
	private ?Authentry_Profile_Markup $profile_markup = null;

	/**
	 * Constructor.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param Authentry_Auth $auth Auth service for passkey limits and role checks.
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
		add_shortcode( 'authentry_button', [ $this, 'render_shortcode' ] );
		add_shortcode( 'authentry_register', [ $this, 'render_register_shortcode' ] );
		add_shortcode( 'authentry_manage', [ $this, 'render_manage_shortcode' ] );
		add_action( 'authentry_render_button', [ $this, 'render_action_button' ], 10, 1 );
		add_action( 'authentry_render_manage', [ $this, 'render_manage_action' ], 10, 1 );
	}

	/**
	 * Render the [authentry_button] shortcode.
	 *
	 * Supported attributes:
	 *   label    — Button text (default: from settings)
	 *   style    — 'default', 'outline', 'ghost'
	 *   redirect — URL to redirect after login (default: from settings)
	 *   class    — Additional CSS classes
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array       $atts    Shortcode attributes.
	 * @param  string|null $content Shortcode content (unused).
	 * @param  string      $tag     Shortcode tag.
	 * @return string               HTML output.
	 */
	public function render_shortcode( array $atts, ?string $content = null, string $tag = '' ): string {
		/**
		 * Fires before rendering the login shortcode; core hooks {@see Authentry::enqueue_public_assets()} here.
		 *
		 * @since 1.0.0
		 */
		do_action( 'authentry_enqueue_public_assets' );

		$default_label = sanitize_text_field(
			authentry_get_button_text()
		);
		$default_redirect = authentry_get( 'redirect_url', home_url( '/' ) );
		$default_style    = authentry_get( 'button_style', 'default' );

		$atts = shortcode_atts(
			[
				'label'    => $default_label,
				'style'    => $default_style,
				'redirect' => $default_redirect,
				'class'    => '',
			],
			$atts,
			'authentry_button'
		);

		$args = [
			'label'    => sanitize_text_field( $atts['label'] ),
			'style'    => sanitize_text_field( $atts['style'] ),
			'redirect' => esc_url_raw( $atts['redirect'] ),
			'class'    => sanitize_html_class( $atts['class'] ),
			'context'  => 'shortcode',
		];

		$html = $this->build_button_output( $args );

		/**
		 * Filter the passkey button HTML output.
		 *
		 * @since 1.0.0
		 *
		 * @param string $html Rendered HTML.
		 * @param array  $args Button arguments.
		 */
		return authentry_kses_passkey_ui_html(
			(string) apply_filters( 'authentry_button_html', $html, $args )
		);
	}

	/**
	 * Render the [authentry_register] shortcode for logged-in passkey enrollment.
	 *
	 * Supported attributes:
	 *   label   — Button text (default: Appearance "Add passkey button text", see authentry_get_register_button_text()).
	 *   style   — 'default', 'outline', 'ghost' (matches login button appearance).
	 *   class   — Extra class on the outer wrapper.
	 *   reload  — Set to 0/false/no/off to skip full page reload after successful registration.
	 *
	 * @see authentry_get_register_button_text()
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array       $atts    Shortcode attributes.
	 * @param  string|null $content Shortcode inner content (unused).
	 * @param  string      $tag     Shortcode tag.
	 * @return string               Safe HTML.
	 */
	public function render_register_shortcode( array $atts, ?string $content = null, string $tag = '' ): string {
		/**
		 * Fires before rendering the register shortcode; core hooks {@see Authentry::enqueue_public_assets()} here.
		 *
		 * @since 1.0.0
		 */
		do_action( 'authentry_enqueue_public_assets' );

		$atts = shortcode_atts(
			[
				'label'   => authentry_get_register_button_text(),
				'style'   => authentry_get( 'button_style', 'default' ),
				'class'   => '',
				'reload'  => '1',
			],
			$atts,
			'authentry_register'
		);

		$label   = sanitize_text_field( $atts['label'] );
		$style   = sanitize_text_field( $atts['style'] );
		$wrapper = sanitize_html_class( $atts['class'] );
		$reload  = isset( $atts['reload'] ) && in_array( strtolower( (string) $atts['reload'] ), [ '0', 'false', 'no', 'off' ], true ) ? '0' : '1';

		if ( ! is_user_logged_in() ) {
			return $this->wrap_register_notice(
				$wrapper,
				esc_html__( 'You must be logged in to register a passkey.', 'authentry' )
			);
		}

		$user_id = get_current_user_id();
		if ( $user_id <= 0 ) {
			return $this->wrap_register_notice(
				$wrapper,
				esc_html__( 'You must be logged in to register a passkey.', 'authentry' )
			);
		}

		if ( ! $this->auth->user_can_register_passkey( $user_id ) ) {
			return $this->wrap_register_notice(
				$wrapper,
				esc_html__( 'Passkey registration is not enabled for your account.', 'authentry' )
			);
		}

		$credentials = $this->auth->get_user_credentials( $user_id );
		$max         = (int) authentry_get( 'max_passkeys', 5 );
		$count       = count( $credentials );

		if ( $count >= $max ) {
			return $this->wrap_register_notice(
				$wrapper,
				esc_html__( 'You have reached the maximum number of passkeys.', 'authentry' )
			);
		}

		$btn_class = 'authentry-btn authentry-register-shortcode-btn';
		if ( 'outline' === $style ) {
			$btn_class .= ' authentry-btn--outline';
		} elseif ( 'ghost' === $style ) {
			$btn_class .= ' authentry-btn--ghost';
		}

		$show_icon = '1' === authentry_get( 'show_icon', '1' );
		$icon_svg  = '';
		if ( $show_icon ) {
			// Enrollment shortcode uses person+check icon; sign-in uses fingerprint via build_button_output().
			$icon_svg = authentry_get_enroll_passkey_button_icon_svg();
		}

		$wrap_classes = 'authentry-register-shortcode-wrap';
		if ( '' !== $wrapper ) {
			$wrap_classes .= ' ' . $wrapper;
		}

		$not_supported_text = esc_html__( 'Your browser does not support passkeys (WebAuthn). Please use a modern browser to register a passkey.', 'authentry' );

		$html = sprintf(
			'<div class="%1$s" data-authentry-register-shortcode="1" data-reload="%2$s"><div class="authentry-register-shortcode-not-supported" role="status"><p>%3$s</p></div><button type="button" class="%4$s">%5$s<span class="authentry-btn-text">%6$s</span><span class="authentry-spinner" aria-hidden="true"></span></button><div class="authentry-register-shortcode-message" role="alert" aria-live="polite"></div></div>',
			esc_attr( $wrap_classes ),
			esc_attr( $reload ),
			$not_supported_text,
			esc_attr( $btn_class ),
			$icon_svg,
			esc_html( $label )
		);

		/**
		 * Filter the register-passkey shortcode HTML.
		 *
		 * @since 1.0.0
		 *
		 * @param string $html    Rendered HTML.
		 * @param array  $context Shortcode attributes used for this render.
		 */
		return authentry_kses_passkey_ui_html(
			(string) apply_filters(
				'authentry_register_shortcode_html',
				$html,
				[
					'label'  => $label,
					'style'  => $style,
					'class'  => $wrapper,
					'reload' => $reload,
				]
			)
		);
	}

	/**
	 * Wrap a plain-text notice for the register shortcode when the button is not shown.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param string $extra_class Optional extra wrapper class.
	 * @param string $message     Escaped message HTML.
	 * @return string
	 */
	private function wrap_register_notice( string $extra_class, string $message ): string {
		$classes = 'authentry-register-shortcode-wrap authentry-register-shortcode-wrap--notice';
		if ( '' !== $extra_class ) {
			$classes .= ' ' . $extra_class;
		}

		return sprintf(
			'<div class="%1$s"><p class="authentry-register-shortcode-notice">%2$s</p></div>',
			esc_attr( $classes ),
			$message
		);
	}

	/**
	 * Render the [authentry_manage] shortcode (full passkey list for logged-in users).
	 *
	 * Supported attributes:
	 *   class  — Extra CSS class on the outer wrapper.
	 *   title  — Optional section heading (default: "Security Keys"; filterable).
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array       $atts    Shortcode attributes.
	 * @param  string|null $content Shortcode inner content (unused).
	 * @param  string      $tag     Shortcode tag.
	 * @return string               Safe HTML.
	 */
	public function render_manage_shortcode( array $atts, ?string $content = null, string $tag = '' ): string {
		do_action( 'authentry_enqueue_public_assets' );

		$atts = shortcode_atts(
			[
				'class' => '',
				'title' => '',
			],
			$atts,
			'authentry_manage'
		);

		return $this->build_manage_output(
			sanitize_html_class( $atts['class'] ),
			sanitize_text_field( $atts['title'] )
		);
	}

	/**
	 * Echo passkey management UI via do_action( 'authentry_render_manage' ).
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param array $args Optional. Keys: class, title.
	 * @return void
	 */
	public function render_manage_action( array $args = [] ): void {
		do_action( 'authentry_enqueue_public_assets' );

		$defaults = [
			'class' => '',
			'title' => '',
		];

		$args = apply_filters( 'authentry_render_manage_args', wp_parse_args( $args, $defaults ), $defaults );

		$html = $this->build_manage_output(
			sanitize_html_class( (string) ( $args['class'] ?? '' ) ),
			sanitize_text_field( (string) ( $args['title'] ?? '' ) )
		);

		echo wp_kses_post( (string) $html );
	}

	/**
	 * Build HTML for the manage shortcode and render_manage action.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param string $wrapper_class Optional extra wrapper class.
	 * @param string $title         Optional custom section title.
	 * @return string
	 */
	private function build_manage_output( string $wrapper_class, string $title ): string {
		if ( ! is_user_logged_in() ) {
			return $this->wrap_manage_notice(
				$wrapper_class,
				esc_html__( 'You must be logged in to manage passkeys.', 'authentry' )
			);
		}

		$user = wp_get_current_user();
		if ( ! $user instanceof \WP_User || $user->ID <= 0 ) {
			return $this->wrap_manage_notice(
				$wrapper_class,
				esc_html__( 'You must be logged in to manage passkeys.', 'authentry' )
			);
		}

		if ( ! current_user_can( 'edit_user', $user->ID ) ) {
			return $this->wrap_manage_notice(
				$wrapper_class,
				esc_html__( 'You are not allowed to manage passkeys for this account.', 'authentry' )
			);
		}

		$heading_filter = null;
		if ( '' !== $title ) {
			$heading_filter = static function () use ( $title ) {
				return $title;
			};
			add_filter( 'authentry_manage_heading', $heading_filter, 10, 2 );
		}

		$wrap_classes = 'authentry-manage-shortcode-wrap';
		if ( '' !== $wrapper_class ) {
			$wrap_classes .= ' ' . $wrapper_class;
		}

		ob_start();
		echo '<div class="' . esc_attr( $wrap_classes ) . '">';
		do_action( 'authentry_before_manage_passkeys', $user );
		$this->get_profile_markup()->render_passkeys_ui( $user, 'frontend' );
		do_action( 'authentry_after_manage_passkeys', $user );
		echo '</div>';
		$html = (string) ob_get_clean();

		if ( null !== $heading_filter ) {
			remove_filter( 'authentry_manage_heading', $heading_filter, 10 );
		}

		// The "post" allowlist has no <input>, which would remove the rename field.
		$allowed          = wp_kses_allowed_html( 'post' );
		$allowed['input'] = [
			'type'       => true,
			'class'      => true,
			'id'         => true,
			'value'      => true,
			'maxlength'  => true,
			'aria-label' => true,
		];

		return wp_kses(
			(string) apply_filters(
				'authentry_manage_shortcode_html',
				$html,
				$user,
				[
					'class' => $wrapper_class,
					'title' => $title,
				]
			),
			$allowed
		);
	}

	/**
	 * Wrap a plain-text notice for the manage shortcode when the UI is not shown.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param string $extra_class Optional extra wrapper class.
	 * @param string $message     Escaped message HTML.
	 * @return string
	 */
	private function wrap_manage_notice( string $extra_class, string $message ): string {
		$classes = 'authentry-manage-shortcode-wrap authentry-manage-shortcode-wrap--notice';
		if ( '' !== $extra_class ) {
			$classes .= ' ' . $extra_class;
		}

		return sprintf(
			'<div class="%1$s"><p class="authentry-manage-shortcode-notice">%2$s</p></div>',
			esc_attr( $classes ),
			$message
		);
	}

	/**
	 * Lazy-load profile markup renderer (shared with {@see Authentry_Profile}).
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return Authentry_Profile_Markup
	 */
	private function get_profile_markup(): Authentry_Profile_Markup {
		if ( null === $this->profile_markup ) {
			$this->profile_markup = new Authentry_Profile_Markup( $this->auth );
		}

		return $this->profile_markup;
	}

	/**
	 * Handle the do_action('authentry_render_button', $args) developer hook.
	 *
	 * Echoes the button directly for use in theme templates.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args Button arguments (same as shortcode).
	 * @return void
	 */
	public function render_action_button( array $args ): void {
		/**
		 * Fires before rendering via {@see 'authentry_render_button'}; loads public CSS/JS when output is late.
		 *
		 * @since 1.0.0
		 */
		do_action( 'authentry_enqueue_public_assets' );

		$defaults = [
			'label'    => authentry_get_button_text(),
			'style'    => sanitize_text_field( authentry_get( 'button_style', 'default' ) ),
			'redirect' => esc_url_raw( authentry_get( 'redirect_url', home_url( '/' ) ) ),
			'class'    => '',
			'context'  => 'action',
		];

		/**
		 * Filter arguments before the sign-in button is rendered from a theme template or custom hook.
		 *
		 * @since 1.0.0
		 *
		 * @param array $args    Button arguments (label, style, redirect, class, context).
		 * @param array $defaults Default arguments from plugin settings.
		 */
		$args = apply_filters( 'authentry_render_button_args', wp_parse_args( $args, $defaults ), $defaults );

		/**
		 * Fires immediately before the sign-in button HTML is echoed (custom login forms).
		 *
		 * @since 1.0.0
		 *
		 * @param array $args Parsed button arguments.
		 */
		do_action( 'authentry_before_render_login_button', $args );

		$html = $this->build_button_output( $args );
		$html = apply_filters( 'authentry_button_html', $html, $args );

		echo authentry_kses_passkey_ui_html( (string) $html );

		/**
		 * Fires immediately after the sign-in button HTML is echoed (custom login forms).
		 *
		 * @since 1.0.0
		 *
		 * @param array $args Parsed button arguments.
		 */
		do_action( 'authentry_after_render_login_button', $args );
	}

	/**
	 * Build the complete button HTML with wrapper.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args Button arguments.
	 * @return string      HTML string.
	 */
	private function build_button_output( array $args ): string {
		$show_icon    = '1' === authentry_get( 'show_icon', '1' );
		$button_style = $args['style'];

		$btn_class = 'authentry-btn';
		if ( 'outline' === $button_style ) {
			$btn_class .= ' authentry-btn--outline';
		} elseif ( 'ghost' === $button_style ) {
			$btn_class .= ' authentry-btn--ghost';
		}

		if ( ! empty( $args['class'] ) ) {
			$btn_class .= ' ' . $args['class'];
		}

		$icon_svg = '';
		if ( $show_icon ) {
			$icon_svg = authentry_get_sign_in_button_icon_svg();
		}

		$unique_id  = 'authentry-btn-' . wp_unique_id();
		$msg_id     = 'authentry-msg-' . wp_unique_id();

		$button = sprintf(
			'<button type="button" class="%s" id="%s" data-redirect="%s" data-context="%s">%s<span class="authentry-btn-text">%s</span><span class="authentry-spinner" aria-hidden="true"></span></button>',
			esc_attr( $btn_class ),
			esc_attr( $unique_id ),
			esc_attr( $args['redirect'] ),
			esc_attr( $args['context'] ?? 'shortcode' ),
			$icon_svg,
			esc_html( $args['label'] )
		);

		return sprintf(
			'<div class="authentry-shortcode-wrap">%s<div id="%s" class="authentry-shortcode-message" role="alert" aria-live="polite"></div></div>',
			$button,
			esc_attr( $msg_id )
		);
	}
}
