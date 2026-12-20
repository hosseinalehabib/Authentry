<?php
/**
 * Admin settings page for Authentry.
 *
 * Registers a top-level Authentry admin menu with section submenus and
 * an in-page tab bar, using the WordPress Settings API.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */
defined( 'ABSPATH' ) || exit;

/**
 * Admin settings class.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Admin {

	/**
	 * Settings sections (General, Appearance, etc.).
	 *
	 * @since 1.0.0
	 * @var   array<string,string>
	 */
	private array $tabs = [];

	/**
	 * Tracks which grouped options were already registered on a settings page.
	 *
	 * @since 1.0.0
	 * @var array<string, bool>
	 */
	private array $registered_setting_groups = [];

	/**
	 * Constructor.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return string[] Tab slugs in display order.
	 */
	private function get_tab_slugs(): array {
		return [ 'general', 'appearance', 'security', 'advanced', 'integration' ];
	}

	/**
	 * Settings section labels (lazy-loaded after {@see 'init'} so translations are valid).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return array<string,string> Tab slug => translated label.
	 */
	private function get_tabs(): array {
		if ( ! empty( $this->tabs ) ) {
			return $this->tabs;
		}

		$labels = [
			'general'     => __( 'General', 'authentry' ),
			'appearance'  => __( 'Appearance', 'authentry' ),
			'security'    => __( 'Security', 'authentry' ),
			'advanced'    => __( 'Advanced', 'authentry' ),
			'integration' => __( 'Integration', 'authentry' ),
		];

		foreach ( $this->get_tab_slugs() as $slug ) {
			if ( isset( $labels[ $slug ] ) ) {
				$this->tabs[ $slug ] = $labels[ $slug ];
			}
		}

		return $this->tabs;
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
		add_action( 'admin_menu', [ $this, 'add_admin_menu' ] );
		add_action( 'admin_init', [ $this, 'register_settings' ] );
		add_action( 'admin_init', [ $this, 'maybe_redirect_tab_query_to_submenu' ] );
		// Fingerprint `<img>` menu icon: contrast on every admin screen (not only plugin settings).
		add_action( 'admin_enqueue_scripts', [ $this, 'enqueue_admin_menu_icon_styles' ] );
		add_action( 'admin_enqueue_scripts', [ $this, 'enqueue_admin_assets' ] );
		add_filter( 'admin_body_class', [ $this, 'append_admin_body_class' ] );
		add_action( 'admin_notices', [ $this, 'maybe_show_proxy_ip_notice' ] );
		add_action( 'wp_ajax_authentry_dismiss_proxy_notice', [ $this, 'ajax_dismiss_proxy_notice' ] );
		$this->register_admin_screen_load_hooks();
	}

	/**
	 * Load minimal CSS so the fingerprint menu icon stays readable on dark and highlighted rows.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function enqueue_admin_menu_icon_styles(): void {
		// Small stylesheet; no dependencies so it loads with default admin styles.
		wp_enqueue_style(
			'authentry-admin-menu-icon',
			AUTHENTRY_PLUGIN_URL . 'admin/css/authentry-admin-menu-icon.css',
			[],
			AUTHENTRY_VERSION
		);
	}

	/**
	 * On the Authentry settings screen only, detach every `admin_notices` / `all_admin_notices`
	 * callback whose implementation is not defined inside this plugin’s files.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function suppress_foreign_admin_notices(): void {
		$this->strip_non_authentry_callbacks_from_hook_tag( 'admin_notices' );
		$this->strip_non_authentry_callbacks_from_hook_tag( 'all_admin_notices' );
	}

	/**
	 * Remove registered callbacks on a notice hook unless they originate from this plugin directory.
	 *
	 * Uses {@see remove_action()} so {@see WP_Hook} priorities stay in sync (direct unset breaks iteration).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $hook_tag The action tag (e.g. `admin_notices`).
	 * @return void
	 */
	private function strip_non_authentry_callbacks_from_hook_tag( string $hook_tag ): void {
		global $wp_filter;
		if ( ! isset( $wp_filter[ $hook_tag ] ) || ! ( $wp_filter[ $hook_tag ] instanceof WP_Hook ) ) {
			return;
		}
		$hook      = $wp_filter[ $hook_tag ];
		$to_remove = array();
		foreach ( $hook->callbacks as $priority => $callbacks ) {
			foreach ( $callbacks as $callback_entry ) {
				$callable = isset( $callback_entry['function'] ) ? $callback_entry['function'] : null;
				if ( null === $callable || $this->is_callback_defined_in_authentry_plugin( $callable ) ) {
					continue;
				}
				$to_remove[] = array(
					'callback' => $callable,
					'priority' => (int) $priority,
				);
			}
		}
		foreach ( $to_remove as $removal ) {
			remove_action( $hook_tag, $removal['callback'], $removal['priority'] );
		}
	}

	/**
	 * Decide whether a callable is implemented in a file under {@see AUTHENTRY_PLUGIN_DIR}.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  mixed $callback A WordPress-style callable or null.
	 * @return bool            True when the declaring file lives inside this plugin.
	 */
	private function is_callback_defined_in_authentry_plugin( $callback ): bool {
		if ( ! is_callable( $callback, true ) ) {
			return false;
		}
		$declaration_file = '';
		try {
			if ( is_string( $callback ) && function_exists( $callback ) ) {
				$reflection       = new \ReflectionFunction( $callback );
				$declaration_file = (string) $reflection->getFileName();
			} elseif ( is_array( $callback ) && isset( $callback[0], $callback[1] ) && is_string( $callback[1] ) ) {
				if ( is_object( $callback[0] ) ) {
					$reflection = new \ReflectionMethod( $callback[0], $callback[1] );
				} elseif ( is_string( $callback[0] ) ) {
					$reflection = new \ReflectionMethod( $callback[0], $callback[1] );
				} else {
					return false;
				}
				$declaration_file = (string) $reflection->getFileName();
			} elseif ( $callback instanceof \Closure ) {
				$reflection       = new \ReflectionFunction( $callback );
				$declaration_file = (string) $reflection->getFileName();
			} elseif ( is_object( $callback ) ) {
				if ( ! is_callable( $callback ) ) {
					return false;
				}
				$reflection       = new \ReflectionMethod( $callback, '__invoke' );
				$declaration_file = (string) $reflection->getFileName();
			} else {
				return false;
			}
		} catch ( \ReflectionException $exception ) {
			return false;
		}
		if ( '' === $declaration_file ) {
			return false;
		}
		$plugin_root     = wp_normalize_path( trailingslashit( AUTHENTRY_PLUGIN_DIR ) );
		$callback_source = wp_normalize_path( $declaration_file );
		return strpos( $callback_source, $plugin_root ) === 0;
	}

	/**
	 * Add a top-level Authentry menu in the admin sidebar.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function add_admin_menu(): void {
		// Fingerprint SVG in admin/images (WP loads it as an <img>; solid fill matches default sidebar greys).
		$menu_icon = $this->get_admin_menu_icon_url();
		add_menu_page(
			__( 'Authentry Settings', 'authentry' ),
			__( 'Authentry', 'authentry' ),
			'manage_options',
			'authentry',
			[ $this, 'render_settings_page' ],
			$menu_icon,
			58
		);

		foreach ( $this->get_tabs() as $tab_key => $tab_label ) {
			$menu_slug = $this->get_tab_menu_slug( $tab_key );
			add_submenu_page(
				'authentry',
				sprintf(
					/* translators: %s: settings section name, e.g. General or Security. */
					__( 'Authentry - %s', 'authentry' ),
					$tab_label
				),
				$tab_label,
				'manage_options',
				$menu_slug,
				[ $this, 'render_settings_page' ]
			);
		}
	}

	/**
	 * Map a settings section slug to its admin.php `page` query value.
	 *
	 * @since 1.2.0
	 *
	 * @param  string $tab Section slug (general, appearance, …).
	 * @return string      Menu page slug for add_submenu_page().
	 */
	private function get_tab_menu_slug( string $tab ): string {
		if ( 'general' === $tab ) {
			return 'authentry';
		}

		return 'authentry-' . $tab;
	}

	/**
	 * Resolve the active settings section from the current admin `page` parameter.
	 *
	 * @since 1.2.0
	 *
	 * @return string Section slug; defaults to general.
	 */
	private function get_current_settings_tab(): string {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- menu routing only.
		$page = isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : 'authentry';

		if ( 'authentry' === $page ) {
			return 'general';
		}

		$prefix = 'authentry-';
		if ( 0 === strpos( $page, $prefix ) ) {
			$tab = substr( $page, strlen( $prefix ) );
			if ( in_array( $tab, $this->get_tab_slugs(), true ) ) {
				return $tab;
			}
		}

		return 'general';
	}

	/**
	 * Admin screen hook suffixes for every Authentry settings submenu.
	 *
	 * @since 1.2.0
	 *
	 * @return string[] Hook suffixes passed to admin_enqueue_scripts.
	 */
	private function get_admin_screen_hook_suffixes(): array {
		$hooks = [ 'toplevel_page_authentry' ];

		foreach ( $this->get_tab_slugs() as $tab_key ) {
			if ( 'general' === $tab_key ) {
				continue;
			}
			$hooks[] = 'authentry_page_' . $this->get_tab_menu_slug( $tab_key );
		}

		return $hooks;
	}

	/**
	 * Whether the current request is a Authentry settings admin screen.
	 *
	 * @since 1.2.0
	 *
	 * @return bool
	 */
	private function is_authentry_admin_screen(): bool {
		if ( ! is_admin() ) {
			return false;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- screen detection only.
		$page = isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : '';

		if ( 'authentry' === $page ) {
			return true;
		}

		return 0 === strpos( $page, 'authentry-' );
	}

	/**
	 * Whether a hook suffix belongs to a Authentry settings screen.
	 *
	 * @since 1.2.0
	 *
	 * @param  string $hook_suffix Current admin screen hook.
	 * @return bool
	 */
	private function is_authentry_admin_hook( string $hook_suffix ): bool {
		return in_array( $hook_suffix, $this->get_admin_screen_hook_suffixes(), true );
	}

	/**
	 * Register load-* hooks so foreign admin notices are stripped on every section screen.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	private function register_admin_screen_load_hooks(): void {
		// Attach one load-* handler per Authentry submenu (general, appearance, security, …).
		foreach ( $this->get_admin_screen_hook_suffixes() as $hook_suffix ) {
			add_action( 'load-' . $hook_suffix, [ $this, 'schedule_foreign_notice_suppression' ] );
		}
	}

	/**
	 * Queue notice suppression before `admin_notices` runs (never during it — that breaks {@see WP_Hook}).
	 *
	 * Late pass on `in_admin_header` catches callbacks registered on `admin_enqueue_scripts`.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	public function schedule_foreign_notice_suppression(): void {
		// Most plugins register on admin_init / admin_menu (before this load-* hook).
		$this->suppress_foreign_admin_notices();
		add_action( 'admin_enqueue_scripts', [ $this, 'suppress_foreign_admin_notices' ], 99999 );
		add_action( 'in_admin_header', [ $this, 'suppress_foreign_admin_notices' ], 0 );
	}

	/**
	 * Redirect ?page=authentry&tab=… URLs to section submenu slugs.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	public function maybe_redirect_tab_query_to_submenu(): void {
		if ( ! is_admin() || ! current_user_can( 'manage_options' ) ) {
			return;
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only redirect guard.
		if ( ! isset( $_GET['page'], $_GET['tab'] ) || 'authentry' !== $_GET['page'] ) {
			return;
		}

		$tab = sanitize_text_field( wp_unslash( $_GET['tab'] ) );
		if ( ! in_array( $tab, $this->get_tab_slugs(), true ) ) {
			return;
		}

		if ( 'general' === $tab ) {
			wp_safe_redirect( $this->get_settings_screen_url( 'general' ) );
			exit;
		}

		wp_safe_redirect( $this->get_settings_screen_url( $tab ) );
		exit;
	}

	/**
	 * Append a body class on Authentry settings screens (sticky footer layout).
	 *
	 * @since 1.2.0
	 *
	 * @param  string $admin_classes Space-separated admin body classes.
	 * @return string
	 */
	public function append_admin_body_class( string $admin_classes ): string {
		if ( $this->is_authentry_admin_screen() ) {
			$admin_classes .= ' authentry-admin-screen';
		}

		return $admin_classes;
	}

	/**
	 * Resolve the shared fingerprint SVG asset (menu + settings header).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return string Absolute URL to the SVG, or `dashicons-lock` if the file is missing.
	 */
	private function get_admin_menu_icon_url(): string {
		$relative = 'admin/images/menu-icon-fingerprint.svg';
		$absolute = AUTHENTRY_PLUGIN_DIR . $relative;
		if ( is_readable( $absolute ) ) {
			return plugins_url( $relative, AUTHENTRY_PLUGIN_FILE );
		}
		return 'dashicons-lock';
	}

	/**
	 * Print the fingerprint icon in the settings page hero header.
	 *
	 * Reuses {@see get_admin_menu_icon_url()} so the header and sidebar menu stay in sync.
	 *
	 * @since 1.2.0
	 *
	 * @return void
	 */
	private function render_settings_header_icon(): void {
		$icon_url = $this->get_admin_menu_icon_url();

		if ( 'dashicons-lock' === $icon_url ) {
			echo '<span class="dashicons dashicons-lock authentry-admin-title__icon" aria-hidden="true"></span>';
			return;
		}

		printf(
			'<img src="%1$s" alt="" class="authentry-admin-title__icon" width="32" height="32" decoding="async" />',
			esc_url( $icon_url )
		);
	}

	/**
	 * Build the URL for a Authentry settings section submenu screen.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $tab Section slug (general, appearance, …).
	 * @return string      Full admin URL.
	 */
	private function get_settings_screen_url( string $tab = 'general' ): string {
		if ( ! in_array( $tab, $this->get_tab_slugs(), true ) ) {
			$tab = 'general';
		}

		return add_query_arg(
			[ 'page' => $this->get_tab_menu_slug( $tab ) ],
			admin_url( 'admin.php' )
		);
	}

	/**
	 * Enqueue admin CSS and JS.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $hook_suffix The current admin page hook suffix.
	 * @return void
	 */
	public function enqueue_admin_assets( string $hook_suffix ): void {
		if ( ! $this->is_authentry_admin_hook( $hook_suffix ) ) {
			return;
		}

		wp_enqueue_style( 'dashicons' );
		wp_enqueue_style( 'wp-color-picker' );
		wp_enqueue_script( 'wp-color-picker' );

		wp_enqueue_style(
			'authentry-admin',
			AUTHENTRY_PLUGIN_URL . 'admin/css/authentry-admin.css',
			[ 'dashicons', 'wp-color-picker' ],
			AUTHENTRY_VERSION
		);

		wp_enqueue_script(
			'authentry-admin',
			AUTHENTRY_PLUGIN_URL . 'admin/js/authentry-admin.js',
			[ 'wp-color-picker' ],
			AUTHENTRY_VERSION,
			true
		);

		wp_localize_script(
			'authentry-admin',
			'authentryAdmin',
			[
				'activeTab' => $this->get_current_settings_tab(),
			]
		);
	}

	/**
	 * Register all plugin settings with the Settings API.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	/**
	 * Register one grouped option with the Settings API (once per page + group).
	 *
	 * @since 1.0.0
	 *
	 * @param string $page  Settings page slug.
	 * @param string $group Group slug from {@see Authentry_Settings}.
	 * @return void
	 */
	private function maybe_register_settings_group( string $page, string $group ): void {
		$token = $page . ':' . $group;
		if ( isset( $this->registered_setting_groups[ $token ] ) ) {
			return;
		}

		$this->registered_setting_groups[ $token ] = true;

		$method = 'sanitize_settings_' . $group;
		$callback = is_callable( [ $this, $method ] ) ? [ $this, $method ] : null;
		if ( null === $callback ) {
			return;
		}

		register_setting(
			$page,
			Authentry_Settings::get_option_name( $group ),
			Authentry_Settings::get_register_setting_args( $group, $callback )
		);
	}

	/**
	 * Sanitize the public settings group on save.
	 *
	 * @since 1.0.0
	 *
	 * @param mixed $input Submitted values.
	 * @return array<string, mixed>
	 */
	public function sanitize_settings_public( $input ): array {
		$out = Authentry_Settings::sanitize_and_merge( Authentry_Settings::GROUP_PUBLIC, $input );
		Authentry_Settings::bust_group_cache( Authentry_Settings::GROUP_PUBLIC );
		return $out;
	}

	/**
	 * Sanitize the features settings group on save.
	 *
	 * @since 1.0.0
	 *
	 * @param mixed $input Submitted values.
	 * @return array<string, mixed>
	 */
	public function sanitize_settings_features( $input ): array {
		$out = Authentry_Settings::sanitize_and_merge( Authentry_Settings::GROUP_FEATURES, $input );
		Authentry_Settings::bust_group_cache( Authentry_Settings::GROUP_FEATURES );
		return $out;
	}

	/**
	 * Sanitize the security settings group on save.
	 *
	 * @since 1.0.0
	 *
	 * @param mixed $input Submitted values.
	 * @return array<string, mixed>
	 */
	public function sanitize_settings_security( $input ): array {
		$out = Authentry_Settings::sanitize_and_merge( Authentry_Settings::GROUP_SECURITY, $input );
		Authentry_Settings::bust_group_cache( Authentry_Settings::GROUP_SECURITY );
		return $out;
	}

	/**
	 * Read a setting value for an admin field.
	 *
	 * @since 1.0.0
	 *
	 * @param array<string, mixed> $args Field arguments.
	 * @return mixed
	 */
	private function get_field_value( array $args ) {
		$key = isset( $args['key'] ) ? (string) $args['key'] : '';
		$default = $args['default'] ?? null;

		return authentry_get( $key, $default );
	}

	/**
	 * Build the HTML name attribute for a grouped settings field.
	 *
	 * @since 1.0.0
	 *
	 * @param array<string, mixed> $args Field arguments.
	 * @return string
	 */
	private function get_field_input_name( array $args ): string {
		$key   = isset( $args['key'] ) ? (string) $args['key'] : '';
		$group = isset( $args['group'] ) ? (string) $args['group'] : Authentry_Settings::GROUP_FEATURES;

		return Authentry_Settings::get_input_name( $group, $key );
	}

	/**
	 * Stable DOM id for a settings control.
	 *
	 * @since 1.0.0
	 *
	 * @param array<string, mixed> $args Field arguments.
	 * @return string
	 */
	private function get_field_html_id( array $args ): string {
		$key = isset( $args['key'] ) ? (string) $args['key'] : 'field';

		return 'authentry-field-' . $key;
	}

	public function register_settings(): void {
		// General tab settings.
		$this->register_general_settings();

		// Appearance tab settings.
		$this->register_appearance_settings();

		// Security tab settings.
		$this->register_security_settings();

		// Advanced tab settings.
		$this->register_advanced_settings();
	}

	/**
	 * Register General tab settings.
	 *
	 * Each entry in the local `$fields` list may include `description` (translated string) shown under the control.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	private function register_general_settings(): void {
		$section = 'authentry_general_section';
		$page    = 'authentry_general';

		add_settings_section( $section, '', '__return_null', $page );

		$fields = [
			[
				'key'         => 'enable_login_form',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Enable on WordPress login form', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'description' => __( 'Shows the passkey sign-in control on wp-login.php so users can authenticate without typing a password when their account has a passkey.', 'authentry' ),
			],
			[
				'key'         => 'enable_usernameless_login',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'label'       => __( 'Enable usernameless passkey login', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'description' => __( 'Allows discoverable credentials: users can start sign-in with only a passkey when the browser supports it, instead of entering a username first.', 'authentry' ),
			],
			[
				'key'         => 'enable_conditional_ui',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'label'       => __( 'Suggest passkeys in the username field', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'description' => __( 'The browser lists saved passkeys in the username autofill on login forms. Requires usernameless login.', 'authentry' ),
			],
			[
				'key'         => 'enable_register_form',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Enable on WordPress registration form', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'description' => __( 'Shows passkey registration on the default WordPress user registration screen so new users can attach a passkey during signup.', 'authentry' ),
			],
			[
				'key'         => 'enable_wc_login',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Enable on WooCommerce login', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'condition'   => 'woocommerce_active',
				'description' => __( 'Adds the passkey button to the WooCommerce “My account” login form alongside the usual username and password fields.', 'authentry' ),
			],
			[
				'key'         => 'enable_wc_register',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Enable on WooCommerce registration', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'condition'   => 'woocommerce_active',
				'description' => __( 'Shows passkey registration on the WooCommerce customer registration form when account creation is enabled.', 'authentry' ),
			],
			[
				'key'         => 'enable_wc_checkout',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Enable on WooCommerce checkout', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'condition'   => 'woocommerce_active',
				'description' => __( 'Offers passkey sign-in to guests at checkout. Shown only when WooCommerce allows logging in during checkout (WooCommerce > Settings > Accounts).', 'authentry' ),
			],
			[
				'key'         => 'enable_wc_passkeys_endpoint',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Show passkeys in WooCommerce My Account', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'condition'   => 'woocommerce_active',
				'description' => __( 'Lets customers manage passkeys from their account area. Turn off to hide passkey management in My Account while keeping login and registration passkey features.', 'authentry' ),
			],
			[
				'key'         => 'wc_my_account_location',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'My Account passkeys placement', 'authentry' ),
				'type'        => 'wc_my_account_location',
				'default'     => 'edit-account',
				'condition'   => 'woocommerce_active',
				'description' => __( 'Choose a separate “Security Keys” menu item and page, or embed passkey management inside the Account details (edit profile) screen. Applies only when passkeys are shown in My Account.', 'authentry' ),
			],
			[
				'key'         => 'redirect_url',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'label'       => __( 'Redirect URL after login', 'authentry' ),
				'type'        => 'url',
				'default'     => home_url( '/' ),
				'description' => __( 'Full URL where users land after a successful passkey login. Defaults to your site home page; use My Account, a member area, or any valid URL on this site.', 'authentry' ),
			],
			[
				'key'         => 'passkey_remember_me',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Keep users signed in after passkey login', 'authentry' ),
				'type'        => 'passkey_remember_me',
				'default'     => 'checkbox',
				'description' => __( '"Follow the Remember Me box" needs a login form with that checkbox; passkey buttons without one end the session when the browser closes.', 'authentry' ),
			],
			[
				'key'         => 'enable_passkey_reminder',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Remind users without a passkey', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '0',
				'description' => __( 'Shows a friendly notice to logged-in users who have not registered a passkey yet, encouraging them to add one from their profile.', 'authentry' ),
			],
			[
				'key'         => 'passkey_reminder_message',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'label'       => __( 'Passkey reminder message', 'authentry' ),
				'type'        => 'textarea',
				'default'     => __( 'You have not registered a passkey yet. Add one from your profile to sign in faster and more securely without a password.', 'authentry' ),
				'description' => __( 'Plain text shown in the built-in reminder. A link to the user profile or WooCommerce account page is added automatically.', 'authentry' ),
			],
			[
				'key'         => 'passkey_reminder_show_admin',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Show passkey reminder in wp-admin', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'description' => __( 'Displays the reminder as an admin notice for eligible users who are signed in to the dashboard.', 'authentry' ),
			],
			[
				'key'         => 'passkey_reminder_show_wc_account',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Show passkey reminder in WooCommerce My Account', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'condition'   => 'woocommerce_active',
				'description' => __( 'Displays the reminder at the top of the My Account content area on every customer account page (Dashboard, Orders, Downloads, and other tabs). Requires WooCommerce.', 'authentry' ),
			],
			[
				'key'         => 'passkey_reminder_dismiss_mode',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Passkey reminder dismiss behaviour', 'authentry' ),
				'type'        => 'passkey_reminder_dismiss_mode',
				'default'     => 'until_passkey',
				'description' => __( 'Choose whether the reminder stays visible until a passkey is added, or whether users may dismiss it.', 'authentry' ),
			],
			[
				'key'         => 'passkey_reminder_show_again',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Show the reminder again after dismiss', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '0',
				'input_class' => 'authentry-passkey-reminder-show-again',
				'description' => __( 'When enabled, a dismissed reminder can reappear after the number of days below. When disabled, dismiss hides the reminder until the user adds a passkey.', 'authentry' ),
			],
			[
				'key'         => 'passkey_reminder_dismiss_days',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'label'       => __( 'Show dismissed reminder again after (days)', 'authentry' ),
				'type'        => 'number',
				'default'     => '7',
				'min'         => '1',
				'max'         => '365',
				'description' => __( 'How many days to wait before showing the reminder again after a user dismisses it.', 'authentry' ),
			],
			[
				'key'         => 'visitor_device_mobile',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'label'       => __( 'Show passkey UI on phones (mobile)', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'description' => __( 'When disabled, visitors detected as phone users will not see passkey buttons or prompts (useful if you want to limit support or testing).', 'authentry' ),
			],
			[
				'key'         => 'visitor_device_tablet',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'label'       => __( 'Show passkey UI on tablets', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'description' => __( 'When disabled, tablet visitors will not see passkey UI; detection uses the same client hints as other device toggles.', 'authentry' ),
			],
			[
				'key'         => 'visitor_device_desktop',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'label'       => __( 'Show passkey UI on desktop / laptop', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'description' => __( 'When disabled, desktop and laptop visitors will not see passkey UI.', 'authentry' ),
			],
			[
				'key'         => 'visitor_browser_chrome',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'label'       => __( 'Show passkey UI in Google Chrome (incl. Chromium, Brave, Opera)', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'description' => __( 'Controls visibility for Chromium-based browsers (Chrome, Brave, Opera, etc.) using client hints.', 'authentry' ),
			],
			[
				'key'         => 'visitor_browser_safari',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'label'       => __( 'Show passkey UI in Safari (incl. WebKit on iOS / iPadOS)', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'description' => __( 'Controls visibility for Safari and WebKit-based browsers, including many iPhone and iPad browsers.', 'authentry' ),
			],
			[
				'key'         => 'visitor_browser_edge',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'label'       => __( 'Show passkey UI in Microsoft Edge', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'description' => __( 'Controls visibility for Microsoft Edge only (Chromium Edge is detected separately from generic Chrome-family hints where applicable).', 'authentry' ),
			],
			[
				'key'         => 'visitor_browser_firefox',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'label'       => __( 'Show passkey UI in Mozilla Firefox', 'authentry' ),
				'type'        => 'checkbox',
				'default'     => '1',
				'description' => __( 'Controls visibility for Mozilla Firefox using client hints.', 'authentry' ),
			],
		];

		foreach ( $fields as $field ) {
			if ( isset( $field['condition'] ) && 'woocommerce_active' === $field['condition'] ) {
				if ( ! class_exists( 'WooCommerce' ) ) {
					continue;
				}
			}

			$this->maybe_register_settings_group( $page, $field['group'] );

			$field_args = [
				'key'        => $field['key'],
				'group'      => $field['group'],
				'default'    => $field['default'],
				'aria_label' => $field['label'],
			];
			if ( ! empty( $field['description'] ) && is_string( $field['description'] ) ) {
				$field_args['description'] = $field['description'];
			}
			if ( isset( $field['min'] ) ) {
				$field_args['min'] = $field['min'];
			}
			if ( isset( $field['max'] ) ) {
				$field_args['max'] = $field['max'];
			}
			if ( ! empty( $field['input_class'] ) && is_string( $field['input_class'] ) ) {
				$field_args['input_class'] = $field['input_class'];
			}

			// Stable row hooks for admin JS toggles (Settings API does not output tr id attributes).
			$row_classes = [
				'authentry-field-row',
				'authentry-field-row--' . sanitize_html_class( (string) $field['key'] ),
			];

			// Initial visibility matches stored values so rows are correct before JS runs.
			if ( ! Authentry_Settings::is_passkey_reminder_setting_row_visible( (string) $field['key'] ) ) {
				$row_classes[] = 'authentry-field-row--hidden';
			}

			if ( 'wc_my_account_location' === $field['key'] && ! Authentry_Settings::is_wc_my_account_location_row_visible() ) {
				$row_classes[] = 'authentry-field-row--hidden';
			}

			$field_args['class'] = implode( ' ', $row_classes );

			add_settings_field(
				'authentry_field_' . $field['key'],
				esc_html( $field['label'] ),
				[ $this, 'render_field_' . $field['type'] ],
				$page,
				$section,
				$field_args
			);
		}
	}

	/**
	 * Register Appearance tab settings.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	private function register_appearance_settings(): void {
		$section = 'authentry_appearance_section';
		$page    = 'authentry_appearance';

		add_settings_section( $section, '', '__return_null', $page );

		$this->maybe_register_settings_group( $page, Authentry_Settings::GROUP_PUBLIC );
		$this->maybe_register_settings_group( $page, Authentry_Settings::GROUP_FEATURES );

		add_settings_field(
			'authentry_button_text',
			esc_html__( 'Sign-in button text', 'authentry' ),
			[ $this, 'render_field_text' ],
			$page,
			$section,
			[
				'key'         => 'button_text',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'default'     => __( 'Sign in with Passkey', 'authentry' ),
				'description' => __( 'Label for the passkey authentication button on login screens, WooCommerce login, the [authentry_button] shortcode, and do_action( \'authentry_render_button\' ).', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_register_button_text',
			esc_html__( 'Add passkey button text', 'authentry' ),
			[ $this, 'render_field_text' ],
			$page,
			$section,
			[
				'key'         => 'register_button_text',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'default'     => __( 'Add a passkey', 'authentry' ),
				'description' => __( 'Label for enrolling a new passkey: WordPress registration form, profile / WooCommerce account, [authentry_register], and [authentry_manage] when the label attribute is omitted.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_button_position',
			esc_html__( 'Button position', 'authentry' ),
			[ $this, 'render_field_position_radio' ],
			$page,
			$section,
			[
				'key'         => 'button_position',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'default'     => 'after',
				'description' => __( 'Controls where the passkey block appears on the default WordPress login screen and the WooCommerce “My account” login form (before fields, after the form, or replacing the password row with a link to show the password again).', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_button_style',
			esc_html__( 'Button style', 'authentry' ),
			[ $this, 'render_field_style_radio' ],
			$page,
			$section,
			[
				'key'         => 'button_style',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'default'     => 'default',
				'description' => __( 'Visual style: solid default button, outlined, or minimal “ghost” appearance.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_primary_color',
			esc_html__( 'Primary color', 'authentry' ),
			[ $this, 'render_field_color' ],
			$page,
			$section,
			[
				'key'         => 'primary_color',
				'group'       => Authentry_Settings::GROUP_PUBLIC,
				'default'     => '#2271b1',
				'description' => __( 'Main accent color for the passkey button and related UI; must be a valid hex color.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_show_icon',
			esc_html__( 'Show passkey icon on button', 'authentry' ),
			[ $this, 'render_field_checkbox' ],
			$page,
			$section,
			[
				'key'         => 'show_icon',
				'group'       => Authentry_Settings::GROUP_FEATURES,
				'default'     => '1',
				'aria_label'  => __( 'Show passkey icon on button', 'authentry' ),
				'description' => __( 'Shows a small passkey / security key style icon beside the button text; turn off for text-only buttons.', 'authentry' ),
			]
		);
	}

	/**
	 * Register Security tab settings.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	private function register_security_settings(): void {
		$section = 'authentry_security_section';
		$page    = 'authentry_security';

		add_settings_section( $section, '', '__return_null', $page );

		$this->maybe_register_settings_group( $page, Authentry_Settings::GROUP_SECURITY );

		add_settings_field(
			'authentry_allowed_roles',
			esc_html__( 'Allowed roles for passkey registration', 'authentry' ),
			[ $this, 'render_field_roles' ],
			$page,
			$section,
			[
				'key'         => 'allowed_roles',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'description' => __( 'Only users whose role is checked here may register new passkeys from their profile or registration flows. Leave roles unchecked to block passkey enrollment for that role. When WooCommerce is active, Customer and Shop manager are allowed by default until you save different choices here.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_max_passkeys',
			esc_html__( 'Max passkeys per user', 'authentry' ),
			[ $this, 'render_field_number' ],
			$page,
			$section,
			[
				'key'         => 'max_passkeys',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => '5',
				'min'         => '1',
				'max'         => '20',
				'description' => __( 'Upper limit of credentials each user can store; helps prevent clutter and reduces impact if an account is misused.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_challenge_expiry',
			esc_html__( 'Challenge expiry (seconds)', 'authentry' ),
			[ $this, 'render_field_number' ],
			$page,
			$section,
			[
				'key'         => 'challenge_expiry',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => '300',
				'min'         => '60',
				'max'         => '3600',
				'description' => __( 'How long a WebAuthn challenge remains valid on the server. Shorter values are stricter; longer values tolerate slow networks but widen the window for replay if a challenge leaked.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_require_password_first',
			esc_html__( 'Require password login before first passkey setup', 'authentry' ),
			[ $this, 'render_field_checkbox' ],
			$page,
			$section,
			[
				'key'         => 'require_password_first',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => '0',
				'aria_label'  => __( 'Require password login before first passkey setup', 'authentry' ),
				'description' => __( 'When enabled, users must sign in with a password at least once before they can add their first passkey, so enrollment is tied to an existing secret.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_run_authenticate_filter',
			esc_html__( 'Respect lockouts and account approval from other plugins', 'authentry' ),
			[ $this, 'render_field_checkbox' ],
			$page,
			$section,
			[
				'key'         => 'run_authenticate_filter',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => '1',
				'aria_label'  => __( 'Respect lockouts and account approval from other plugins', 'authentry' ),
				'description' => __( 'Respect lockouts and account approval from other plugins. Turn off only if a plugin wrongly blocks passkey logins.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_detailed_login_errors',
			esc_html__( 'Detailed login error messages', 'authentry' ),
			[ $this, 'render_field_checkbox' ],
			$page,
			$section,
			[
				'key'         => 'detailed_login_errors',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => '0',
				'aria_label'  => __( 'Detailed login error messages', 'authentry' ),
				'description' => __( 'Helpful messages for users, but reveal whether an account exists and whether it has passkeys. Leave off to prevent account enumeration.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_user_verification',
			esc_html__( 'User verification', 'authentry' ),
			[ $this, 'render_field_user_verification' ],
			$page,
			$section,
			[
				'key'         => 'user_verification',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => 'preferred',
				'description' => __( 'Preferred accepts a touch-only security key. Required demands a PIN, fingerprint, or face check on the device.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_rate_limit_max',
			esc_html__( 'Rate limit max requests', 'authentry' ),
			[ $this, 'render_field_number' ],
			$page,
			$section,
			[
				'key'         => 'rate_limit_max',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => '10',
				'min'         => '3',
				'max'         => '100',
				'description' => __( 'Maximum requests per client IP in each rate-limit window, per endpoint bucket (challenge, verify, register).', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_rate_limit_window',
			esc_html__( 'Rate limit window (seconds)', 'authentry' ),
			[ $this, 'render_field_number' ],
			$page,
			$section,
			[
				'key'         => 'rate_limit_window',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => '60',
				'min'         => '10',
				'max'         => '3600',
				'description' => __( 'Fixed window length for rate limiting. Counters reset when the window rolls over.', 'authentry' ),
			]
		);
	}

	/**
	 * Register Advanced tab settings.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	private function register_advanced_settings(): void {
		$section = 'authentry_advanced_section';
		$page    = 'authentry_advanced';

		add_settings_section( $section, '', '__return_null', $page );

		$this->maybe_register_settings_group( $page, Authentry_Settings::GROUP_SECURITY );

		add_settings_field(
			'authentry_rp_id',
			esc_html__( 'RP ID override', 'authentry' ),
			[ $this, 'render_field_text' ],
			$page,
			$section,
			[
				'key'         => 'rp_id',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => authentry_get_rp_id(),
				'description' => __( 'WebAuthn Relying Party ID: normally your registrable domain (e.g. example.com). Change only if you understand passkey scoping and HTTPS requirements.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_rp_name',
			esc_html__( 'RP Name', 'authentry' ),
			[ $this, 'render_field_text' ],
			$page,
			$section,
			[
				'key'         => 'rp_name',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => get_bloginfo( 'name' ),
				'description' => __( 'Human-readable site name shown in the browser or OS passkey picker; defaults to your site title.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_ip_source',
			esc_html__( 'Client IP source', 'authentry' ),
			[ $this, 'render_field_ip_source' ],
			$page,
			$section,
			[
				'key'         => 'ip_source',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => 'remote_addr',
				'description' => __( 'How Authentry resolves the visitor IP for rate limiting. Use Cloudflare or a forwarded header only when traffic reaches PHP through a trusted proxy.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_trusted_proxies',
			esc_html__( 'Trusted proxies', 'authentry' ),
			[ $this, 'render_field_textarea' ],
			$page,
			$section,
			[
				'key'         => 'trusted_proxies',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => '',
				'description' => __( 'One IP or CIDR per line (IPv4 or IPv6). Required when Client IP source is X-Forwarded-For or X-Real-IP. REMOTE_ADDR must match a trusted proxy before those headers are used.', 'authentry' ),
			]
		);

		add_settings_field(
			'authentry_remove_data_on_uninstall',
			esc_html__( 'Remove all data on uninstall', 'authentry' ),
			[ $this, 'render_field_checkbox' ],
			$page,
			$section,
			[
				'key'         => 'remove_data_on_uninstall',
				'group'       => Authentry_Settings::GROUP_SECURITY,
				'default'     => '0',
				'aria_label'  => __( 'Remove all data on uninstall', 'authentry' ),
				'description' => __( 'If enabled, deleting the plugin from the Plugins screen also removes options and stored passkey metadata from the database. This cannot be undone.', 'authentry' ),
			]
		);
	}

	// =========================================================================
	// FIELD RENDERERS
	// =========================================================================

	/**
	 * Print optional help copy under a settings control.
	 *
	 * Expects a plain translated string in {@see $args['description']}; output is escaped for HTML.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args Field arguments; may include `description` (string).
	 * @return void
	 */
	private function render_field_help_text( array $args ): void {
		// Bail when no description was registered for this field.
		if ( empty( $args['description'] ) || ! is_string( $args['description'] ) ) {
			return;
		}
		// WordPress admin uses `.description` for muted helper text under controls.
		printf(
			'<p class="description">%s</p>',
			esc_html( $args['description'] )
		);
	}

	/**
	 * Render a checkbox field.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args {
	 *     Field arguments.
	 *
	 *     @type string $id                 Option name and input id.
	 *     @type string $default            Default stored value ('1' or '0').
	 *     @type string $aria_label         Optional compact row label for the toggle.
	 *     @type string $description Optional short help shown under the control.
	 * }
	 * @return void
	 */
	public function render_field_checkbox( array $args ): void {
		// Option key and stored value determine whether the control is checked.
		$id      = $this->get_field_html_id( $args );
		$name    = $this->get_field_input_name( $args );
		$value   = $this->get_field_value( $args );
		$checked = checked( '1', (string) $value, false );

		// Hidden "0" ensures unchecked boxes are present in POST (otherwise the prior value is kept on save).
		printf(
			'<input type="hidden" name="%1$s" value="0" />',
			esc_attr( $name )
		);

		// When the settings row already has a visible title, use a compact switch plus aria-label only.
		$aria_source = isset( $args['aria_label'] ) ? $args['aria_label'] : __( 'Enable', 'authentry' );
		$aria_label  = wp_strip_all_tags( is_string( $aria_source ) ? $aria_source : '' );
		if ( '' === $aria_label ) {
			$aria_label = __( 'Enable', 'authentry' );
		}
		$compact = isset( $args['aria_label'] );
		$input_class = 'authentry-toggle__input';
		if ( ! empty( $args['input_class'] ) && is_string( $args['input_class'] ) ) {
			$input_class .= ' ' . esc_attr( trim( $args['input_class'] ) );
		}

		// Native checkbox stays focusable; track UI is wired via label[for].
		echo '<span class="authentry-toggle' . ( $compact ? ' authentry-toggle--compact' : '' ) . '">';
		printf(
			'<input type="checkbox" class="%1$s" id="%2$s" name="%3$s" value="1" aria-label="%4$s" %5$s />',
			esc_attr( $input_class ),
			esc_attr( $id ),
			esc_attr( $name ),
			esc_attr( $aria_label ),
			$checked
		);
		echo '<label class="authentry-toggle__ui" for="' . esc_attr( $id ) . '">';
		echo '<span class="authentry-toggle__track" aria-hidden="true"><span class="authentry-toggle__thumb"></span></span>';
		if ( ! $compact ) {
			printf(
				'<span class="authentry-toggle__label">%s</span>',
				esc_html__( 'Enable', 'authentry' )
			);
		}
		echo '</label>';
		echo '</span>';
		// Optional admin-facing explanation for this option.
		$this->render_field_help_text( $args );
	}

	/**
	 * Render a text input field.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args {
	 *     Field arguments.
	 *
	 *     @type string $id          Option name and input id.
	 *     @type string $default     Default when option is missing.
	 *     @type string $description Optional short help shown under the control.
	 * }
	 * @return void
	 */
	public function render_field_text( array $args ): void {
		$id    = $this->get_field_html_id( $args );
		$name  = $this->get_field_input_name( $args );
		$value = (string) $this->get_field_value( $args );
		printf(
			'<input type="text" id="%s" name="%s" value="%s" class="regular-text authentry-input" />',
			esc_attr( $id ),
			esc_attr( $name ),
			esc_attr( $value )
		);
		$this->render_field_help_text( $args );
	}

	/**
	 * Render a multiline textarea field.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args Field arguments.
	 * @return void
	 */
	public function render_field_textarea( array $args ): void {
		$id    = $this->get_field_html_id( $args );
		$name  = $this->get_field_input_name( $args );
		$value = (string) $this->get_field_value( $args );
		printf(
			'<textarea id="%1$s" name="%2$s" class="large-text authentry-textarea" rows="4">%3$s</textarea>',
			esc_attr( $id ),
			esc_attr( $name ),
			esc_textarea( $value )
		);
		$this->render_field_help_text( $args );
	}

	/**
	 * Render the Client IP source select with detected header values.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args Field arguments.
	 * @return void
	 */
	/**
	 * Render the user verification select field.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args Field arguments.
	 * @return void
	 */
	public function render_field_user_verification( array $args ): void {
		$id    = $this->get_field_html_id( $args );
		$name  = $this->get_field_input_name( $args );
		$value = (string) $this->get_field_value( $args );
		$opts  = [
			'preferred' => __( 'Preferred (default)', 'authentry' ),
			'required'  => __( 'Required (PIN / biometric)', 'authentry' ),
		];

		echo '<select id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" class="authentry-input">';
		foreach ( $opts as $opt_value => $label ) {
			printf(
				'<option value="%1$s" %2$s>%3$s</option>',
				esc_attr( $opt_value ),
				selected( $value, $opt_value, false ),
				esc_html( $label )
			);
		}
		echo '</select>';
		$this->render_field_help_text( $args );
	}

	public function render_field_ip_source( array $args ): void {
		$id      = $this->get_field_html_id( $args );
		$name    = $this->get_field_input_name( $args );
		$value   = (string) $this->get_field_value( $args );
		$options = [
			'remote_addr'     => __( 'REMOTE_ADDR only (default)', 'authentry' ),
			'cloudflare'      => __( 'Cloudflare CF-Connecting-IP', 'authentry' ),
			'x_forwarded_for' => __( 'X-Forwarded-For (trusted proxies)', 'authentry' ),
			'x_real_ip'       => __( 'X-Real-IP (trusted proxies)', 'authentry' ),
		];

		echo '<select id="' . esc_attr( $id ) . '" name="' . esc_attr( $name ) . '" class="authentry-input">';
		foreach ( $options as $opt_value => $label ) {
			printf(
				'<option value="%1$s" %2$s>%3$s</option>',
				esc_attr( $opt_value ),
				selected( $value, $opt_value, false ),
				esc_html( $label )
			);
		}
		echo '</select>';

		$detected = $this->get_detected_ip_headers_summary();
		if ( '' !== $detected ) {
			echo '<p class="description"><code>' . esc_html( $detected ) . '</code></p>';
		}

		$this->render_field_help_text( $args );
	}

	/**
	 * Build a short summary of proxy-related request headers for admins.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return string Human-readable detected values.
	 */
	private function get_detected_ip_headers_summary(): string {
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '-';
		$cf     = isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) : '-';
		$xff    = isset( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_FOR'] ) ) : '-';

		return sprintf(
			/* translators: 1: REMOTE_ADDR, 2: CF-Connecting-IP, 3: X-Forwarded-For */
			__( 'REMOTE_ADDR: %1$s, CF-Connecting-IP: %2$s, X-Forwarded-For: %3$s', 'authentry' ),
			$remote,
			$cf,
			$xff
		);
	}

	/**
	 * Dismissible notice when proxy headers are present but ignored.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function maybe_show_proxy_ip_notice(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || false === strpos( (string) $screen->id, 'authentry' ) ) {
			return;
		}

		if ( get_user_meta( get_current_user_id(), 'authentry_dismiss_proxy_notice', true ) ) {
			return;
		}

		$source = authentry_get( 'ip_source', 'remote_addr' );
		if ( 'remote_addr' !== $source ) {
			return;
		}

		$has_proxy_header = ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] )
			|| ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] )
			|| ! empty( $_SERVER['HTTP_X_REAL_IP'] );

		if ( ! $has_proxy_header ) {
			return;
		}

		$advanced_url = admin_url( 'admin.php?page=authentry-advanced' );
		echo '<div class="notice notice-warning is-dismissible authentry-proxy-notice"><p>';
		echo esc_html__( 'Your site seems to be behind a proxy/CDN. Set Authentry → Advanced → Client IP source so rate limiting uses the real visitor IP.', 'authentry' );
		echo ' <a href="' . esc_url( $advanced_url ) . '">' . esc_html__( 'Open Advanced settings', 'authentry' ) . '</a>';
		echo '</p></div>';
	}

	/**
	 * AJAX: dismiss the proxy IP admin notice for the current user.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function ajax_dismiss_proxy_notice(): void {
		check_ajax_referer( 'authentry_dismiss_proxy_notice', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
		update_user_meta( get_current_user_id(), 'authentry_dismiss_proxy_notice', '1' );
		wp_send_json_success();
	}

	/**
	 * Render a URL input field.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args {
	 *     Field arguments.
	 *
	 *     @type string $id          Option name and input id.
	 *     @type string $default     Default when option is missing.
	 *     @type string $description Optional short help shown under the control.
	 * }
	 * @return void
	 */
	public function render_field_url( array $args ): void {
		$id    = $this->get_field_html_id( $args );
		$name  = $this->get_field_input_name( $args );
		$value = (string) $this->get_field_value( $args );
		printf(
			'<input type="url" id="%s" name="%s" value="%s" class="regular-text authentry-input" />',
			esc_attr( $id ),
			esc_attr( $name ),
			esc_url( $value )
		);
		$this->render_field_help_text( $args );
	}

	/**
	 * Render a number input field.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args {
	 *     Field arguments.
	 *
	 *     @type string $id          Option name and input id.
	 *     @type string $default     Default when option is missing.
	 *     @type string $min         Minimum allowed value.
	 *     @type string $max         Maximum allowed value.
	 *     @type string $description Optional short help shown under the control.
	 * }
	 * @return void
	 */
	public function render_field_number( array $args ): void {
		$id    = $this->get_field_html_id( $args );
		$name  = $this->get_field_input_name( $args );
		$min   = $args['min'] ?? '0';
		$max   = $args['max'] ?? '9999';
		$value = (string) $this->get_field_value( $args );
		printf(
			'<input type="number" id="%s" name="%s" value="%s" min="%s" max="%s" class="small-text authentry-input authentry-input--number" />',
			esc_attr( $id ),
			esc_attr( $name ),
			esc_attr( $value ),
			esc_attr( $min ),
			esc_attr( $max )
		);
		$this->render_field_help_text( $args );
	}

	/**
	 * Render a color picker field.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args {
	 *     Field arguments.
	 *
	 *     @type string $id          Option name and input id.
	 *     @type string $default     Default color when option is missing.
	 *     @type string $description Optional short help shown under the control.
	 * }
	 * @return void
	 */
	public function render_field_color( array $args ): void {
		$id      = $this->get_field_html_id( $args );
		$name    = $this->get_field_input_name( $args );
		$default = $args['default'] ?? '#2271b1';
		$value   = (string) $this->get_field_value( $args );
		printf(
			'<input type="text" id="%s" name="%s" value="%s" class="authentry-color-picker" data-default-color="%s" />',
			esc_attr( $id ),
			esc_attr( $name ),
			esc_attr( $value ),
			esc_attr( $default )
		);
		$this->render_field_help_text( $args );
	}

	/**
	 * Render button position radio buttons.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args {
	 *     Field arguments.
	 *
	 *     @type string $id          Option name.
	 *     @type string $description Optional short help shown under the control.
	 * }
	 * @return void
	 */
	public function render_field_position_radio( array $args ): void {
		$id    = $this->get_field_html_id( $args );
		$name  = $this->get_field_input_name( $args );
		$value = (string) $this->get_field_value( $args );
		$options = [
			'before'  => __( 'Before form', 'authentry' ),
			'after'   => __( 'After form', 'authentry' ),
			'replace' => __( 'Replace password field', 'authentry' ),
		];

		echo '<div class="authentry-radio-group" role="radiogroup" aria-label="' . esc_attr__( 'Button position', 'authentry' ) . '">';

		foreach ( $options as $key => $label ) {
			$input_id = $id . '-' . $key;
			echo '<label class="authentry-field-choice authentry-field-choice--radio" for="' . esc_attr( $input_id ) . '">';
			printf(
				'<input class="authentry-field-choice__input" type="radio" id="%1$s" name="%2$s" value="%3$s" %4$s />',
				esc_attr( $input_id ),
				esc_attr( $name ),
				esc_attr( $key ),
				checked( $key, $value, false )
			);
			echo '<span class="authentry-field-choice__indicator" aria-hidden="true"></span>';
			printf(
				'<span class="authentry-field-choice__text">%s</span>',
				esc_html( $label )
			);
			echo '</label>';
		}

		echo '</div>';
		$this->render_field_help_text( $args );
	}

	/**
	 * Render button style radio buttons.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args {
	 *     Field arguments.
	 *
	 *     @type string $id          Option name.
	 *     @type string $description Optional short help shown under the control.
	 * }
	 * @return void
	 */
	public function render_field_style_radio( array $args ): void {
		$id    = $this->get_field_html_id( $args );
		$name  = $this->get_field_input_name( $args );
		$value = (string) $this->get_field_value( $args );
		$options = [
			'default' => __( 'Default (filled)', 'authentry' ),
			'outline' => __( 'Outline', 'authentry' ),
			'ghost'   => __( 'Ghost', 'authentry' ),
		];

		echo '<div class="authentry-radio-group" role="radiogroup" aria-label="' . esc_attr__( 'Button style', 'authentry' ) . '">';

		foreach ( $options as $key => $label ) {
			$input_id = $id . '-' . $key;
			echo '<label class="authentry-field-choice authentry-field-choice--radio" for="' . esc_attr( $input_id ) . '">';
			printf(
				'<input class="authentry-field-choice__input" type="radio" id="%1$s" name="%2$s" value="%3$s" %4$s />',
				esc_attr( $input_id ),
				esc_attr( $name ),
				esc_attr( $key ),
				checked( $key, $value, false )
			);
			echo '<span class="authentry-field-choice__indicator" aria-hidden="true"></span>';
			printf(
				'<span class="authentry-field-choice__text">%s</span>',
				esc_html( $label )
			);
			echo '</label>';
		}

		echo '</div>';
		$this->render_field_help_text( $args );
	}

	/**
	 * Render WooCommerce My Account passkeys placement radio buttons.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args {
	 *     Field arguments.
	 *
	 *     @type string $id          Option name.
	 *     @type string $default     Default placement slug.
	 *     @type string $description Optional short help shown under the control.
	 * }
	 * @return void
	 */
	public function render_field_wc_my_account_location( array $args ): void {
		$id    = $this->get_field_html_id( $args );
		$name  = $this->get_field_input_name( $args );
		$value = (string) $this->get_field_value( $args );
		$options = [
			'endpoint'     => __( 'Separate menu item (endpoint)', 'authentry' ),
			'edit-account' => __( 'Inside Account details (edit profile)', 'authentry' ),
		];

		echo '<div class="authentry-radio-group" role="radiogroup" aria-label="' . esc_attr__( 'My Account passkeys placement', 'authentry' ) . '">';

		foreach ( $options as $key => $label ) {
			$input_id = $id . '-' . $key;
			echo '<label class="authentry-field-choice authentry-field-choice--radio" for="' . esc_attr( $input_id ) . '">';
			printf(
				'<input class="authentry-field-choice__input" type="radio" id="%1$s" name="%2$s" value="%3$s" %4$s />',
				esc_attr( $input_id ),
				esc_attr( $name ),
				esc_attr( $key ),
				checked( $key, $value, false )
			);
			echo '<span class="authentry-field-choice__indicator" aria-hidden="true"></span>';
			printf(
				'<span class="authentry-field-choice__text">%s</span>',
				esc_html( $label )
			);
			echo '</label>';
		}

		echo '</div>';
		$this->render_field_help_text( $args );
	}

	/**
	 * Render "keep users signed in" radio buttons.
	 *
	 * @since  1.3.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args Field arguments.
	 * @return void
	 */
	public function render_field_passkey_remember_me( array $args ): void {
		$id    = $this->get_field_html_id( $args );
		$name  = $this->get_field_input_name( $args );
		$value = (string) $this->get_field_value( $args );
		$options = [
			'checkbox' => __( 'Follow the Remember Me box', 'authentry' ),
			'always'   => __( 'Always', 'authentry' ),
			'never'    => __( 'Never', 'authentry' ),
		];

		echo '<div class="authentry-radio-group" role="radiogroup" aria-label="' . esc_attr__( 'Keep users signed in after passkey login', 'authentry' ) . '">';

		foreach ( $options as $key => $label ) {
			$input_id = $id . '-' . $key;
			echo '<label class="authentry-field-choice authentry-field-choice--radio" for="' . esc_attr( $input_id ) . '">';
			printf(
				'<input class="authentry-field-choice__input" type="radio" id="%1$s" name="%2$s" value="%3$s" %4$s />',
				esc_attr( $input_id ),
				esc_attr( $name ),
				esc_attr( $key ),
				checked( $key, $value, false )
			);
			echo '<span class="authentry-field-choice__indicator" aria-hidden="true"></span>';
			printf(
				'<span class="authentry-field-choice__text">%s</span>',
				esc_html( $label )
			);
			echo '</label>';
		}

		echo '</div>';
		$this->render_field_help_text( $args );
	}

	/**
	 * Render passkey reminder dismiss behaviour radio buttons.
	 *
	 * @since  1.1.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args Field arguments.
	 * @return void
	 */
	public function render_field_passkey_reminder_dismiss_mode( array $args ): void {
		$id      = $this->get_field_html_id( $args );
		$name    = $this->get_field_input_name( $args );
		$value   = (string) $this->get_field_value( $args );
		$options = [
			'until_passkey'  => __( 'Always show until a passkey is added', 'authentry' ),
			'allow_dismiss'  => __( 'Allow users to dismiss the reminder', 'authentry' ),
		];

		echo '<div class="authentry-radio-group" role="radiogroup" aria-label="' . esc_attr__( 'Passkey reminder dismiss behaviour', 'authentry' ) . '">';

		foreach ( $options as $key => $label ) {
			$input_id = $id . '-' . $key;
			echo '<label class="authentry-field-choice authentry-field-choice--radio" for="' . esc_attr( $input_id ) . '">';
			printf(
				'<input class="authentry-field-choice__input authentry-passkey-reminder-dismiss-mode" type="radio" id="%1$s" name="%2$s" value="%3$s" %4$s />',
				esc_attr( $input_id ),
				esc_attr( $name ),
				esc_attr( $key ),
				checked( $key, $value, false )
			);
			echo '<span class="authentry-field-choice__indicator" aria-hidden="true"></span>';
			printf(
				'<span class="authentry-field-choice__text">%s</span>',
				esc_html( $label )
			);
			echo '</label>';
		}

		echo '</div>';
		$this->render_field_help_text( $args );
	}

	/**
	 * Render allowed-roles checkboxes.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $args {
	 *     Field arguments.
	 *
	 *     @type string $id          Option name.
	 *     @type string $description Optional short help shown under the control.
	 * }
	 * @return void
	 */
	public function render_field_roles( array $args ): void {
		$id_prefix = $this->get_field_html_id( $args );
		$name      = $this->get_field_input_name( $args ) . '[]';
		// Match runtime checks: defaults include WooCommerce roles until settings are saved once.
		$saved     = authentry_get_allowed_roles();
		$roles     = wp_roles()->get_names();

		foreach ( $roles as $role_slug => $role_name ) {
			// Stable id per role so label[for] matches input id (keyboard + screen reader friendly).
			$field_id = $id_prefix . '-' . $role_slug;
			$is_on    = in_array( $role_slug, $saved, true );

			echo '<span class="authentry-toggle authentry-toggle--block">';
			printf(
				'<input type="checkbox" class="authentry-toggle__input" id="%1$s" name="%2$s" value="%3$s" %4$s />',
				esc_attr( $field_id ),
				esc_attr( $name ),
				esc_attr( $role_slug ),
				checked( $is_on, true, false )
			);
			printf(
				'<label class="authentry-toggle__ui" for="%1$s"><span class="authentry-toggle__track" aria-hidden="true"><span class="authentry-toggle__thumb"></span></span><span class="authentry-toggle__label">%2$s</span></label>',
				esc_attr( $field_id ),
				esc_html( translate_user_role( $role_name ) )
			);
			echo '</span>';
		}
		$this->render_field_help_text( $args );
	}

	// =========================================================================
	// SANITIZE CALLBACKS
	// =========================================================================

	/**
	 * Sanitize a checkbox value.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  mixed $value The raw value.
	 * @return string       '1' or '0'.
	 */
	public function sanitize_checkbox( $value ): string {
		return ( '1' === $value || true === $value ) ? '1' : '0';
	}

	/**
	 * Sanitize WooCommerce My Account passkeys placement.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  mixed $value Raw submitted value.
	 * @return string      "endpoint" or "edit-account".
	 */
	public function sanitize_wc_my_account_location( $value ): string {
		$allowed = [ 'endpoint', 'edit-account' ];
		$value   = is_string( $value ) ? sanitize_text_field( $value ) : '';

		if ( ! in_array( $value, $allowed, true ) ) {
			return 'edit-account';
		}

		return $value;
	}

	/**
	 * Sanitize a URL value.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  mixed $value The raw value.
	 * @return string       Sanitized URL.
	 */
	public function sanitize_url( $value ): string {
		return authentry_safe_redirect_url( (string) $value, home_url( '/' ) );
	}

	/**
	 * Sanitize the max passkeys number.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  mixed $value The raw value.
	 * @return int          Clamped integer between 1 and 20.
	 */
	public function sanitize_max_passkeys( $value ): int {
		$int = absint( $value );
		return max( 1, min( 20, $int ) );
	}

	/**
	 * Sanitize allowed roles array.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  mixed $value The raw value.
	 * @return array        Array of sanitized role slugs.
	 */
	public function sanitize_roles( $value ): array {
		if ( ! is_array( $value ) ) {
			return [];
		}

		return authentry_sanitize_role_slugs( $value );
	}

	// =========================================================================
	// PAGE RENDERER
	// =========================================================================

	/**
	 * Render the full settings page.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public function render_settings_page(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You do not have sufficient permissions to access this page.', 'authentry' ) );
		}

		$active_tab = $this->get_current_settings_tab();
		// Wider wrap when the review/support sidebar sits beside tab content (all tabs use this layout).
		$wrap_classes = 'wrap authentry-admin-wrap authentry-admin-wrap--with-sidebar';
		if ( 'integration' !== $active_tab ) {
			$wrap_classes .= ' authentry-admin-wrap--sticky-save';
		}
		?>
		<div class="<?php echo esc_attr( $wrap_classes ); ?>">
			<div class="authentry-admin-header">
				<div class="authentry-admin-header__inner">
					<h1 class="authentry-admin-title">
						<?php $this->render_settings_header_icon(); ?>
						<span class="authentry-admin-title__text"><?php esc_html_e( 'Authentry', 'authentry' ); ?></span>
					</h1>
					<p class="authentry-tagline"><?php esc_html_e( 'Passwordless login for WordPress. Fast, secure and modern.', 'authentry' ); ?></p>
				</div>
			</div>

			<nav class="authentry-tabs" role="tablist" aria-label="<?php esc_attr_e( 'Settings sections', 'authentry' ); ?>">
				<?php foreach ( $this->get_tabs() as $tab_key => $tab_label ) : ?>
					<a
						href="<?php echo esc_url( $this->get_settings_screen_url( $tab_key ) ); ?>"
						class="<?php echo esc_attr( 'authentry-tab' . ( $active_tab === $tab_key ? ' authentry-tab--active' : '' ) ); ?>"
						role="tab"
						aria-selected="<?php echo esc_attr( $active_tab === $tab_key ? 'true' : 'false' ); ?>"
						data-tab="<?php echo esc_attr( $tab_key ); ?>"
					>
						<?php echo esc_html( $tab_label ); ?>
					</a>
				<?php endforeach; ?>
			</nav>

			<div class="authentry-tab-content">
				<div class="authentry-settings-layout">
					<div class="authentry-settings-layout__main">
						<?php if ( 'integration' === $active_tab ) : ?>
							<?php $this->render_integration_tab(); ?>
						<?php else : ?>
							<div class="authentry-settings-card">
								<form method="post" action="options.php" novalidate class="authentry-settings-form" id="authentry-settings-form">
									<?php
									// Load the correct Settings API page slug for the active tab.
									$page_key = 'authentry_' . $active_tab;
									settings_fields( $page_key );
									do_settings_sections( $page_key );
									submit_button(
										__( 'Save settings', 'authentry' ),
										'primary',
										'submit',
										true,
										[
											'class' => 'authentry-save-button',
											'id'    => 'authentry-save-settings-submit',
										]
									);
									?>
								</form>
							</div>
						<?php endif; ?>
					</div>
					<?php $this->render_settings_sidebar(); ?>
				</div>
			</div>
			<?php
			if ( 'integration' !== $active_tab ) {
				$this->render_sticky_settings_footer();
			}
			?>
		</div>
		<?php
	}

	/**
	 * Fixed footer with a duplicate save control so long settings tabs can be saved without scrolling.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	private function render_sticky_settings_footer(): void {
		?>
		<div
			class="authentry-settings-footer"
			role="region"
			aria-label="<?php esc_attr_e( 'Save settings', 'authentry' ); ?>"
		>
			<div class="authentry-settings-footer__inner">
				<button type="button" class="button button-primary button-large authentry-sticky-save-button" id="authentry-sticky-save">
					<?php esc_html_e( 'Save settings', 'authentry' ); ?>
				</button>
			</div>
		</div>
		<?php
	}

	/**
	 * Outputs the settings sidebar (review and support) shown beside every tab on this screen.
	 *
	 * External links use `rel` attributes suitable for `target="_blank"` per WordPress admin conventions.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	private function render_settings_sidebar(): void {
		// WordPress.org plugin support and reviews URLs (slug matches the plugin directory name).
		$review_url  = 'https://wordpress.org/support/plugin/authentry/reviews/#new-post';
		$support_url = 'https://wordpress.org/support/plugin/authentry/';
		?>
		<aside class="authentry-settings-sidebar" aria-label="<?php esc_attr_e( 'Community and support', 'authentry' ); ?>">
			<?php // Review request: short copy plus primary CTA to the plugin reviews screen. ?>
			<section class="authentry-sidebar-card">
				<h2 class="authentry-sidebar-card__title">
					<?php esc_html_e( 'Enjoying Authentry? ⭐', 'authentry' ); ?>
				</h2>
				<p class="authentry-sidebar-card__text">
					<?php esc_html_e( 'Authentry is completely free. If it has made sign-in easier or more secure on your site, a short five-star review on WordPress.org helps others find it and encourages more free improvements. Thank you in advance!', 'authentry' ); ?>
				</p>
				<p class="authentry-sidebar-card__actions">
					<a
						class="button button-primary"
						href="<?php echo esc_url( $review_url ); ?>"
						target="_blank"
						rel="noopener noreferrer"
					>
						<?php esc_html_e( 'Leave a five-star review', 'authentry' ); ?>
					</a>
				</p>
			</section>
			<?php // Support: secondary CTA to the plugin support forum on WordPress.org. ?>
			<section class="authentry-sidebar-card">
				<h2 class="authentry-sidebar-card__title">
					<?php esc_html_e( 'Need help? 💬', 'authentry' ); ?>
				</h2>
				<p class="authentry-sidebar-card__text">
					<?php esc_html_e( 'If you need setup help, have a question, or run into an issue, open a support thread on WordPress.org. I am happy to help you. 😊', 'authentry' ); ?>
				</p>
				<p class="authentry-sidebar-card__actions">
					<a
						class="button button-secondary"
						href="<?php echo esc_url( $support_url ); ?>"
						target="_blank"
						rel="noopener noreferrer"
					>
						<?php esc_html_e( 'Open support', 'authentry' ); ?>
					</a>
				</p>
			</section>
		</aside>
		<?php
	}

	/**
	 * Render the Integration (informational) tab content.
	 *
	 * Documents public shortcodes, template/action hooks, filters, and REST routes
	 * that match {@see Authentry_Shortcode}, {@see Authentry_API}, and {@see Authentry_Auth}.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	private function render_integration_tab(): void {
		// Example PHP for filters (nowdoc avoids accidental variable interpolation; escaped on output).
		$integration_filter_snippets = <<<'AUTHENTRY_INTEGRATION_FILTERS'
// Modify creation options before challenge is sent to browser (logged-in registration).
add_filter( 'authentry_creation_options', function( $options, $user_id ) {
    return $options;
}, 10, 2 );

// Modify signup creation options for wp-login.php register (no WordPress user yet).
add_filter( 'authentry_signup_creation_options', function( $options ) {
    return $options;
}, 10, 1 );

// Modify request options before authentication challenge ($user_id is 0 in usernameless mode).
add_filter( 'authentry_request_options', function( $options, $user_id ) {
    return $options;
}, 10, 2 );

// Modify redirect URL after successful passkey login.
add_filter( 'authentry_redirect_url', function( $url, $user ) {
    return home_url( '/dashboard/' );
}, 10, 2 );

// Modify the rendered sign-in button HTML (shortcode, login, WooCommerce, authentry_render_button).
add_filter( 'authentry_button_html', function( $html, $args ) {
    return $html;
}, 10, 2 );

// Modify the [authentry_register] shortcode wrapper HTML ($context: label, style, class, reload).
add_filter( 'authentry_register_shortcode_html', function( $html, $context ) {
    return $html;
}, 10, 2 );

// Modify the [authentry_manage] shortcode HTML ($context: class, title).
add_filter( 'authentry_manage_shortcode_html', function( $html, $user, $context ) {
    return $html;
}, 10, 3 );

// Custom login form: map your email/username field (first matching selector wins).
add_filter( 'authentry_login_username_selectors', function( $selectors ) {
    $selectors[] = '#my-login-email';
    return $selectors;
} );

// Custom login form: adjust button args when using do_action( 'authentry_render_button' ).
add_filter( 'authentry_render_button_args', function( $args, $defaults ) {
    return $args;
}, 10, 2 );

// Check whether a user has registered a passkey (also available as user meta authentry_has_passkey).
add_filter( 'authentry_user_has_passkey', function( $has_passkey, $user_id ) {
    return $has_passkey;
}, 10, 2 );

// Control the built-in passkey setup reminder notice.
add_filter( 'authentry_show_passkey_reminder', function( $show, $user_id ) {
    return $show;
}, 10, 2 );

// Change the profile URL linked from the built-in reminder.
add_filter( 'authentry_passkey_reminder_profile_url', function( $url, $user_id, $context ) {
    return $url;
}, 10, 3 );

// Extra login policy after a valid passkey assertion (return WP_Error to block).
add_filter( 'authentry_authenticate_user', function( $user ) {
    return $user;
}, 10, 1 );

// Whether passkey login satisfies compatible 2FA plugins.
add_filter( 'authentry_passkey_satisfies_2fa', function( $satisfies ) {
    return $satisfies;
}, 10, 1 );

// Override resolved client IP used for rate limiting.
add_filter( 'authentry_client_ip', function( $ip ) {
    return $ip;
}, 10, 1 );

// Adjust rate-limit max / window: return [ 'max' => int, 'window' => int ].
add_filter( 'authentry_rate_limit', function( $limits, $bucket ) {
    return $limits;
}, 10, 2 );

// Exact-match allowed WebAuthn origins (scheme://host[:port]).
add_filter( 'authentry_allowed_origins', function( $origins ) {
    return $origins;
}, 10, 1 );

// Whether the current user may manage another user's passkeys.
add_filter( 'authentry_can_manage_user_passkeys', function( $can, $target_user_id, $actor_id ) {
    return $can;
}, 10, 3 );

// Gate debug logging from authentry_log().
add_filter( 'authentry_debug_log', function( $enabled ) {
    return $enabled;
}, 10, 1 );

// Add or change the provider names used to name new passkeys (AAGUID => name).
add_filter( 'authentry_aaguid_catalog', function( $catalog ) {
    return $catalog;
}, 10, 1 );

// Render the reminder inside a custom member panel or template.
do_action( 'authentry_render_passkey_reminder', [
    'context' => 'member-dashboard',
    'force'   => false,
] );
AUTHENTRY_INTEGRATION_FILTERS;

		// Example: print the sign-in button from a theme template (arguments override option defaults).
		$integration_do_render_button = <<<'AUTHENTRY_INTEGRATION_RENDER'
do_action( 'authentry_render_button', [
    'label'    => 'Sign in with Passkey',
    'style'    => 'default',
    'redirect' => '',
    'class'    => '',
    'context'  => 'action',
] );
AUTHENTRY_INTEGRATION_RENDER;

		$integration_do_render_manage = <<<'AUTHENTRY_INTEGRATION_RENDER_MANAGE'
do_action( 'authentry_render_manage', [
    'class' => '',
    'title' => 'Security Keys',
] );
AUTHENTRY_INTEGRATION_RENDER_MANAGE;

		// Example: listen after the wp-login.php passkey block (divider, button, message).
		$integration_after_login_snippet = <<<'AUTHENTRY_INTEGRATION_AFTER_LOGIN'
add_action( 'authentry_after_login_button', function( $args ) {
    // $args: label, style, redirect, class, context.
}, 10, 1 );
AUTHENTRY_INTEGRATION_AFTER_LOGIN;

		// Example: trigger the same asset enqueue used when the register shortcode runs late.
		$integration_enqueue_snippet = <<<'AUTHENTRY_INTEGRATION_ENQUEUE'
do_action( 'authentry_enqueue_public_assets' );
AUTHENTRY_INTEGRATION_ENQUEUE;

		// Lifecycle hooks for logging, emails, and custom integrations (1.2.0+).
		$integration_lifecycle_snippet = <<<'AUTHENTRY_INTEGRATION_LIFECYCLE'
add_action( 'authentry_passkey_registered', function( $credential_db_id, $user_id, $info ) {
    // $info: device_name, aaguid, context (profile|signup).
}, 10, 3 );

add_action( 'authentry_passkey_renamed', function( $credential_db_id, $user_id, $new_name, $actor_id ) {
}, 10, 4 );

add_action( 'authentry_passkey_deleted', function( $credential_db_id, $user_id, $actor_id ) {
}, 10, 3 );

add_action( 'authentry_login_success', function( $user, $credential_db_id ) {
}, 10, 2 );

add_action( 'authentry_login_failed', function( $reason_code, $user_id, $context ) {
}, 10, 3 );

add_action( 'authentry_rate_limited', function( $bucket, $ip ) {
}, 10, 2 );
AUTHENTRY_INTEGRATION_LIFECYCLE;

		?>
		<div class="authentry-settings-card authentry-integration-tab">
			<div class="authentry-info-card">
				<h2><?php esc_html_e( 'PHP Action Hooks', 'authentry' ); ?></h2>
				<h3 class="authentry-integration-subheading"><?php esc_html_e( 'Render the sign-in button in a template', 'authentry' ); ?></h3>
				<p><?php esc_html_e( 'Outputs the same button as the shortcode. Omitted keys fall back to your Appearance and General settings.', 'authentry' ); ?></p>
				<pre class="authentry-code-block"><?php echo esc_html( $integration_do_render_button ); ?></pre>

				<h3 class="authentry-integration-subheading"><?php esc_html_e( 'Render passkey management in a template', 'authentry' ); ?></h3>
				<p><?php esc_html_e( 'Outputs the same UI as [authentry_manage] for logged-in users (list, rename, delete, add).', 'authentry' ); ?></p>
				<pre class="authentry-code-block"><?php echo esc_html( $integration_do_render_manage ); ?></pre>

				<h3 class="authentry-integration-subheading"><?php esc_html_e( 'Render the passkey setup reminder in a custom panel', 'authentry' ); ?></h3>
				<p><?php esc_html_e( 'Outputs the same reminder shown in WooCommerce My Account. Use force => true to display it even when the global reminder setting is disabled.', 'authentry' ); ?></p>
				<pre class="authentry-code-block"><?php echo esc_html( "do_action( 'authentry_render_passkey_reminder', [\n    'context' => 'member-dashboard',\n    'force'   => false,\n] );\n\n// Or return HTML:\n\$html = authentry_get_passkey_reminder_html( [ 'context' => 'member-dashboard' ] );" ); ?></pre>

				<h3 class="authentry-integration-subheading"><?php esc_html_e( 'After the wp-login.php passkey block', 'authentry' ); ?></h3>
				<p><?php esc_html_e( 'Runs after the divider, button, and message area on the core login screen. Use it to append custom markup next to the bundled passkey UI.', 'authentry' ); ?></p>
				<pre class="authentry-code-block"><?php echo esc_html( $integration_after_login_snippet ); ?></pre>

				<h3 class="authentry-integration-subheading"><?php esc_html_e( 'Custom login templates (before/after button HTML)', 'authentry' ); ?></h3>
				<p><?php esc_html_e( 'Fires when do_action( \'authentry_render_button\' ) runs in a theme template.', 'authentry' ); ?></p>
				<pre class="authentry-code-block"><?php echo esc_html( "do_action( 'authentry_before_render_login_button', \$args );\ndo_action( 'authentry_after_render_login_button', \$args );" ); ?></pre>

				<h3 class="authentry-integration-subheading"><?php esc_html_e( 'Enqueue public passkey assets', 'authentry' ); ?></h3>
				<p><?php esc_html_e( 'The plugin registers its stylesheet and script on this hook. The register shortcode may fire it when output is built after the normal enqueue point; you can call it from custom code for the same effect.', 'authentry' ); ?></p>
				<pre class="authentry-code-block"><?php echo esc_html( $integration_enqueue_snippet ); ?></pre>

				<h3 class="authentry-integration-subheading"><?php esc_html_e( 'Lifecycle events (passkeys and login)', 'authentry' ); ?></h3>
				<p><?php esc_html_e( 'Hook these actions to log activity, send emails, or sync external systems. Never log challenges, public keys, signatures, session tokens, or full credential IDs.', 'authentry' ); ?></p>
				<pre class="authentry-code-block"><?php echo esc_html( $integration_lifecycle_snippet ); ?></pre>
			</div>

			<div class="authentry-info-card">
				<h2><?php esc_html_e( 'Shortcodes', 'authentry' ); ?></h2>
				<p><?php esc_html_e( 'For sign-in and register shortcodes, style may be default, outline, or ghost (same as Appearance).', 'authentry' ); ?></p>
				<p><strong><?php esc_html_e( 'Sign in (guests)', 'authentry' ); ?></strong> - <?php esc_html_e( 'Renders the passkey login button. Use in posts, pages, or widgets:', 'authentry' ); ?></p>
				<pre class="authentry-code-block"><?php echo esc_html( '[authentry_button label="Sign in with Passkey" style="default" redirect="" class=""]' ); ?></pre>
				<p><strong><?php esc_html_e( 'Add a passkey (logged-in users)', 'authentry' ); ?></strong> - <?php esc_html_e( 'Lets the current user register another passkey. Omit label to use the Add passkey button text setting under Appearance.', 'authentry' ); ?></p>
				<pre class="authentry-code-block"><?php echo esc_html( '[authentry_register label="Add a passkey" style="default" class="" reload="1"]' ); ?></pre>
				<p><?php esc_html_e( 'Use reload="0" (or false, no, off) to stay on the page after a successful registration instead of reloading.', 'authentry' ); ?></p>
				<p><strong><?php esc_html_e( 'Manage passkeys (logged-in users)', 'authentry' ); ?></strong> - <?php esc_html_e( 'Full passkey table: list, rename, delete, and add. Ideal for custom account panels:', 'authentry' ); ?></p>
				<pre class="authentry-code-block"><?php echo esc_html( '[authentry_manage class="" title=""]' ); ?></pre>
			</div>

			<div class="authentry-info-card">
				<h2><?php esc_html_e( 'Passkey status helpers', 'authentry' ); ?></h2>
				<p><?php esc_html_e( 'Use these helpers to build your own reminders or conditional UI for users who have not added a passkey yet.', 'authentry' ); ?></p>
				<pre class="authentry-code-block"><?php echo esc_html( "if ( ! authentry_user_has_passkey( \$user_id ) ) {\n    // Show your custom reminder.\n}\n\n// Cached user meta (synced when credentials change): '1' or '0'.\n\$has = get_user_meta( \$user_id, 'authentry_has_passkey', true );\n\n// Dismiss snooze timestamp (when dismiss is allowed):\n\$dismissed_at = get_user_meta( \$user_id, 'authentry_passkey_reminder_dismissed_at', true );" ); ?></pre>
				<p><?php esc_html_e( 'Built-in dismiss behaviour is configured under Authentry > General: always show until a passkey is added, allow dismiss, optionally re-show after N days.', 'authentry' ); ?></p>
			</div>

			<div class="authentry-info-card">
				<h2><?php esc_html_e( 'Available Filters', 'authentry' ); ?></h2>
				<pre class="authentry-code-block"><?php echo esc_html( $integration_filter_snippets ); ?></pre>
			</div>

			<div class="authentry-info-card">
				<h2><?php esc_html_e( 'REST API Endpoints', 'authentry' ); ?></h2>
				<p><?php esc_html_e( 'Base path:', 'authentry' ); ?> <code><?php echo esc_html( rest_url( 'authentry/v1' ) ); ?></code></p>
				<table class="authentry-table widefat striped">
					<thead>
						<tr>
							<th><?php esc_html_e( 'Method', 'authentry' ); ?></th>
							<th><?php esc_html_e( 'Endpoint', 'authentry' ); ?></th>
							<th><?php esc_html_e( 'Access', 'authentry' ); ?></th>
							<th><?php esc_html_e( 'Description', 'authentry' ); ?></th>
						</tr>
					</thead>
					<tbody>
						<tr>
							<td>POST</td>
							<td><code>/wp-json/authentry/v1/register/challenge</code></td>
							<td><?php esc_html_e( 'Signed-in user', 'authentry' ); ?></td>
							<td><?php esc_html_e( 'Get registration challenge for the current user', 'authentry' ); ?></td>
						</tr>
						<tr>
							<td>POST</td>
							<td><code>/wp-json/authentry/v1/register/signup-challenge</code></td>
							<td><?php esc_html_e( 'Public', 'authentry' ); ?></td>
							<td><?php esc_html_e( 'Get registration challenge during wp-login.php signup (no user yet)', 'authentry' ); ?></td>
						</tr>
						<tr>
							<td>POST</td>
							<td><code>/wp-json/authentry/v1/register/verify</code></td>
							<td><?php esc_html_e( 'Signed-in user', 'authentry' ); ?></td>
							<td><?php esc_html_e( 'Verify registration and store the credential', 'authentry' ); ?></td>
						</tr>
						<tr>
							<td>POST</td>
							<td><code>/wp-json/authentry/v1/auth/challenge</code></td>
							<td><?php esc_html_e( 'Public', 'authentry' ); ?></td>
							<td><?php esc_html_e( 'Get authentication challenge', 'authentry' ); ?></td>
						</tr>
						<tr>
							<td>POST</td>
							<td><code>/wp-json/authentry/v1/auth/verify</code></td>
							<td><?php esc_html_e( 'Public', 'authentry' ); ?></td>
							<td><?php esc_html_e( 'Verify authentication and create a session. Optional: remember (boolean; used when the Keep users signed in setting follows the checkbox) and redirect_to (same-site URL).', 'authentry' ); ?></td>
						</tr>
						<tr>
							<td>GET</td>
							<td><code>/wp-json/authentry/v1/credentials</code></td>
							<td><?php esc_html_e( 'Signed-in user', 'authentry' ); ?></td>
							<td><?php esc_html_e( 'List credentials (optional user_id for admins managing another user)', 'authentry' ); ?></td>
						</tr>
						<tr>
							<td>DELETE</td>
							<td><code>/wp-json/authentry/v1/credentials</code></td>
							<td><?php esc_html_e( 'Signed-in user', 'authentry' ); ?></td>
							<td><?php esc_html_e( 'Delete all credentials for the current user, or for user_id when permitted', 'authentry' ); ?></td>
						</tr>
						<tr>
							<td>DELETE</td>
							<td><code>/wp-json/authentry/v1/credential/{id}</code></td>
							<td><?php esc_html_e( 'Signed-in user', 'authentry' ); ?></td>
							<td><?php esc_html_e( 'Delete one credential by numeric row id (optional user_id for admins)', 'authentry' ); ?></td>
						</tr>
						<tr>
							<td>POST</td>
							<td><code>/wp-json/authentry/v1/credential/{id}/rename</code></td>
							<td><?php esc_html_e( 'Signed-in user', 'authentry' ); ?></td>
							<td><?php esc_html_e( 'Rename a credential (device_name in JSON body; optional user_id for admins)', 'authentry' ); ?></td>
						</tr>
					</tbody>
				</table>
			</div>

			<div class="authentry-info-card">
				<h2><?php esc_html_e( 'JavaScript API', 'authentry' ); ?></h2>
				<p><?php esc_html_e( 'Starts a passkey sign-in from your own script. Both options are optional.', 'authentry' ); ?></p>
				<pre class="authentry-code-block"><?php echo esc_html( "Authentry.authenticate( username, { remember: true, redirect: '/my-account/' } );" ); ?></pre>
			</div>
		</div>
		<?php
	}
}