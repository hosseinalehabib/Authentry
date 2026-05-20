<?php
/**
 * User profile passkey management section.
 *
 * Adds a passkey management UI to both the WP admin profile page
 * and the WooCommerce My Account area.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */
defined( 'ABSPATH' ) || exit;

require_once __DIR__ . '/class-authentry-profile-markup.php';

/**
 * Profile class — manages passkey UI on user profile pages.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Profile {

	/**
	 * HTML renderer for passkey lists.
	 *
	 * @since 1.0.0
	 * @var   Authentry_Profile_Markup
	 */
	private Authentry_Profile_Markup $markup;

	/**
	 * Constructor.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param Authentry_Auth $auth Auth handler.
	 */
	public function __construct( Authentry_Auth $auth ) {
		$this->markup = new Authentry_Profile_Markup( $auth );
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
		add_action( 'show_user_profile', [ $this, 'render_profile_section' ] );
		add_action( 'edit_user_profile', [ $this, 'render_profile_section' ] );

		if ( ! class_exists( 'WooCommerce' ) ) {
			return;
		}

		// Features group save (General tab) — flush when WooCommerce passkeys placement/visibility changes.
		add_action( 'update_option_' . Authentry_Settings::OPTION_FEATURES, [ $this, 'maybe_flush_rewrite_rules_after_features_option_save' ], 10, 2 );

		if ( ! $this->is_wc_my_account_passkeys_enabled() ) {
			return;
		}

		if ( $this->is_wc_endpoint_location() ) {
			add_filter( 'woocommerce_account_menu_items', [ $this, 'add_wc_menu_item' ] );
			add_action( 'woocommerce_account_passkeys_endpoint', [ $this, 'render_wc_passkeys_page' ] );
			add_action( 'init', [ $this, 'register_wc_endpoint' ] );
			return;
		}

		add_action( 'woocommerce_edit_account_form', [ $this, 'render_wc_passkeys_in_edit_account' ], 20 );
	}

	/**
	 * Whether passkey management is enabled in WooCommerce My Account.
	 *
	 * @since 1.0.0
	 * @return bool True when the setting is on (WooCommerce must be active before hooks run).
	 */
	private function is_wc_my_account_passkeys_enabled(): bool {
		return '1' === authentry_get( 'enable_wc_passkeys_endpoint', '1' );
	}

	/**
	 * Stored placement for WooCommerce My Account passkeys UI.
	 *
	 * @since 1.2.0
	 * @return string "endpoint" or "edit-account".
	 */
	private function get_wc_my_account_location(): string {
		$location = authentry_get( 'wc_my_account_location', 'edit-account' );
		$allowed  = [ 'endpoint', 'edit-account' ];

		if ( ! is_string( $location ) || ! in_array( $location, $allowed, true ) ) {
			return 'edit-account';
		}

		return $location;
	}

	/**
	 * Whether passkeys use a dedicated My Account endpoint and menu item.
	 *
	 * @since 1.2.0
	 * @return bool
	 */
	private function is_wc_endpoint_location(): bool {
		return 'endpoint' === $this->get_wc_my_account_location();
	}

	/**
	 * Flush permalinks when WooCommerce passkeys placement or visibility changes in features settings.
	 *
	 * @since 1.2.0
	 *
	 * @param mixed $old_value Previous `authentry_settings_features` array.
	 * @param mixed $value     New `authentry_settings_features` array.
	 * @return void
	 */
	public function maybe_flush_rewrite_rules_after_features_option_save( $old_value, $value ): void {
		$old_features = is_array( $old_value ) ? $old_value : array();
		$new_features = is_array( $value ) ? $value : array();

		$old_enable   = isset( $old_features['enable_wc_passkeys_endpoint'] ) ? (string) $old_features['enable_wc_passkeys_endpoint'] : '1';
		$new_enable   = isset( $new_features['enable_wc_passkeys_endpoint'] ) ? (string) $new_features['enable_wc_passkeys_endpoint'] : '1';
		$old_location = isset( $old_features['wc_my_account_location'] ) ? (string) $old_features['wc_my_account_location'] : 'edit-account';
		$new_location = isset( $new_features['wc_my_account_location'] ) ? (string) $new_features['wc_my_account_location'] : 'edit-account';

		if ( $old_enable === $new_enable && $old_location === $new_location ) {
			return;
		}

		Authentry_Settings::bust_group_cache( Authentry_Settings::GROUP_FEATURES );
		$this->flush_rewrite_rules_after_wc_passkeys_setting_change( $new_features );
	}

	/**
	 * Flush rewrite rules after passkeys endpoint-related options change.
	 *
	 * Registers the endpoint on the current request before flushing so the saved
	 * rules include /my-account/passkeys/ when placement switches to "endpoint".
	 *
	 * @since 1.0.0
	 *
	 * @param array<string, mixed> $features Saved features group values used to decide endpoint registration.
	 * @return void
	 */
	public function flush_rewrite_rules_after_wc_passkeys_setting_change( array $features ): void {
		if ( $this->should_register_wc_passkeys_endpoint_from_features( $features ) ) {
			$this->register_wc_endpoint();
		}

		flush_rewrite_rules( false );
	}

	/**
	 * Whether the passkeys WooCommerce endpoint should be in rewrite rules now.
	 *
	 * @since 1.2.0
	 *
	 * @param array<string, mixed> $features Features option array (post-save values).
	 * @return bool
	 */
	private function should_register_wc_passkeys_endpoint_from_features( array $features ): bool {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return false;
		}

		if ( '1' !== (string) ( $features['enable_wc_passkeys_endpoint'] ?? '1' ) ) {
			return false;
		}

		$location = (string) ( $features['wc_my_account_location'] ?? 'edit-account' );
		$allowed  = array( 'endpoint', 'edit-account' );

		if ( ! in_array( $location, $allowed, true ) ) {
			return false;
		}

		return 'endpoint' === $location;
	}

	/**
	 * Whether the passkeys WooCommerce endpoint should be in rewrite rules now.
	 *
	 * Uses current stored settings (runtime hooks).
	 *
	 * @since 1.2.0
	 * @return bool
	 */
	private function should_register_wc_passkeys_endpoint(): bool {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return false;
		}

		if ( '1' !== authentry_get( 'enable_wc_passkeys_endpoint', '1' ) ) {
			return false;
		}

		return $this->is_wc_endpoint_location();
	}

	/**
	 * Register the WooCommerce My Account endpoint.
	 *
	 * @since  1.0.0
	 * @return void
	 */
	public function register_wc_endpoint(): void {
		add_rewrite_endpoint( 'passkeys', EP_ROOT | EP_PAGES );
	}

	/**
	 * Add "Security Keys" menu item to WooCommerce My Account navigation.
	 *
	 * @since  1.0.0
	 * @param  array $items Existing menu items.
	 * @return array        Modified menu items.
	 */
	public function add_wc_menu_item( array $items ): array {
		$logout = $items['customer-logout'] ?? null;
		unset( $items['customer-logout'] );

		$items['passkeys'] = __( 'Security Keys', 'authentry' );

		if ( null !== $logout ) {
			$items['customer-logout'] = $logout;
		}

		return $items;
	}

	/**
	 * Render the passkey section on the WP admin profile page.
	 *
	 * @since  1.0.0
	 * @param  \WP_User $user The user being edited.
	 * @return void
	 */
	public function render_profile_section( \WP_User $user ): void {
		if ( ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}

		$this->markup->render_passkeys_ui( $user, 'admin' );
	}

	/**
	 * Render the passkey management page inside WooCommerce My Account.
	 *
	 * @since 1.0.0
	 * @return void
	 */
	public function render_wc_passkeys_page(): void {
		if ( ! is_user_logged_in() ) {
			echo '<p>' . esc_html__( 'You must be logged in to manage passkeys.', 'authentry' ) . '</p>';
			return;
		}

		$user = wp_get_current_user();
		if ( ! current_user_can( 'edit_user', $user->ID ) ) {
			wc_print_notice( esc_html__( 'You are not allowed to manage passkeys for this account.', 'authentry' ), 'error' );
			return;
		}

		/**
		 * Fires before the passkeys block on the WooCommerce My Account passkeys endpoint.
		 *
		 * @since 1.0.0
		 *
		 * @param \WP_User $user The logged-in customer.
		 */
		do_action( 'woocommerce_before_account_passkeys', $user );

		$this->markup->render_passkeys_ui( $user, 'woocommerce' );

		/**
		 * Fires after the passkeys block on the WooCommerce My Account passkeys endpoint.
		 *
		 * @since 1.0.0
		 *
		 * @param \WP_User $user The logged-in customer.
		 */
		do_action( 'woocommerce_after_account_passkeys', $user );
	}

	/**
	 * Render passkey management inside the WooCommerce Account details (edit profile) form.
	 *
	 * @since 1.2.0
	 * @return void
	 */
	public function render_wc_passkeys_in_edit_account(): void {
		if ( ! is_user_logged_in() ) {
			return;
		}

		$user = wp_get_current_user();
		if ( ! current_user_can( 'edit_user', $user->ID ) ) {
			return;
		}

		/**
		 * Fires before the passkeys block on the WooCommerce Account details form.
		 *
		 * @since 1.2.0
		 *
		 * @param \WP_User $user The logged-in customer.
		 */
		do_action( 'woocommerce_before_account_passkeys', $user );

		echo '<div class="authentry-wc-edit-account-passkeys">';
		$this->markup->render_passkeys_ui( $user, 'woocommerce' );
		echo '</div>';

		/**
		 * Fires after the passkeys block on the WooCommerce Account details form.
		 *
		 * @since 1.2.0
		 *
		 * @param \WP_User $user The logged-in customer.
		 */
		do_action( 'woocommerce_after_account_passkeys', $user );
	}
}
