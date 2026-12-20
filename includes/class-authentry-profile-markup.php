<?php
/**
 * HTML markup for passkey lists on wp-admin profile, WooCommerce My Account, and front-end shortcodes.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */
defined( 'ABSPATH' ) || exit;

/**
 * Renders passkey management UI (shared structure, context-specific classes).
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Profile_Markup {

	/**
	 * Auth service for credential rows.
	 *
	 * @since 1.0.0
	 * @var   Authentry_Auth
	 */
	private Authentry_Auth $auth;

	/**
	 * @since 1.0.0
	 * @param Authentry_Auth $auth Auth handler.
	 */
	public function __construct( Authentry_Auth $auth ) {
		$this->auth = $auth;
	}

	/**
	 * Output passkey management markup for wp-admin, WooCommerce, or front-end contexts.
	 *
	 * @since 1.0.0
	 * @param \WP_User $user    User whose passkeys are shown.
	 * @param string   $context "admin", "woocommerce", or "frontend".
	 * @return void
	 */
	public function render_passkeys_ui( \WP_User $user, string $context ): void {
		$allowed_contexts = [ 'admin', 'woocommerce', 'frontend' ];
		if ( ! in_array( $context, $allowed_contexts, true ) ) {
			return;
		}

		$credentials     = $this->auth->get_user_credentials( $user->ID );
		$max             = (int) authentry_get( 'max_passkeys', 5 );
		$count           = count( $credentials );
		$is_other_user   = (int) $user->ID !== (int) get_current_user_id();
		// Passkeys can only be enrolled on the user's own device/session.
		$can_add         = ! $is_other_user && $this->auth->user_can_register_passkey( $user->ID ) && $count < $max;
		$can_remove_all  = $is_other_user && $count > 0 && current_user_can( 'edit_user', $user->ID )
			&& (bool) apply_filters( 'authentry_can_manage_user_passkeys', current_user_can( 'edit_users' ), (int) $user->ID );
		$is_wc           = 'woocommerce' === $context;
		$is_frontend     = 'frontend' === $context;
		$is_admin        = 'admin' === $context;

		$wrapper_class = $is_wc ? 'authentry-wc-account-passkeys' : 'authentry-profile-section';
		?>
		<div class="<?php echo esc_attr( $wrapper_class ); ?>" id="authentry-profile" data-user-id="<?php echo esc_attr( (string) $user->ID ); ?>">
			<?php if ( $is_wc ) : ?>
				<?php
				// Same default label as the My Account menu item; filterable for themes.
				$page_heading = apply_filters( 'authentry_woocommerce_passkeys_heading', __( 'Security Keys', 'authentry' ), $user );
				?>
				<h2><?php echo esc_html( $page_heading ); ?></h2>
			<?php elseif ( $is_frontend ) : ?>
				<?php
				$page_heading = apply_filters( 'authentry_manage_heading', __( 'Security Keys', 'authentry' ), $user );
				?>
				<h2><?php echo esc_html( $page_heading ); ?></h2>
			<?php else : ?>
				<h2><?php esc_html_e( 'Passkeys (Passwordless Login)', 'authentry' ); ?></h2>
			<?php endif; ?>

			<?php if ( $is_wc ) : ?>
				<p class="authentry-wc-account-passkeys__intro">
					<?php
					printf(
						/* translators: 1: registered count, 2: max count */
						esc_html__( '%1$d of %2$d passkeys registered.', 'authentry' ),
						(int) $count,
						(int) $max
					);
					?>
				</p>
			<?php elseif ( $is_frontend ) : ?>
				<p class="authentry-manage-intro">
					<?php
					printf(
						/* translators: 1: registered count, 2: max count */
						esc_html__( '%1$d of %2$d passkeys registered.', 'authentry' ),
						(int) $count,
						(int) $max
					);
					?>
				</p>
			<?php else : ?>
				<p class="description">
					<?php
					printf(
						/* translators: 1: registered count, 2: max count */
						esc_html__( '%1$d of %2$d passkeys registered.', 'authentry' ),
						(int) $count,
						(int) $max
					);
					?>
				</p>
			<?php endif; ?>

			<div id="authentry-profile-message" class="authentry-profile-message" role="alert" aria-live="polite"></div>

			<div class="authentry-not-supported-notice authentry-is-hidden" id="authentry-not-supported">
				<?php if ( $is_wc ) : ?>
					<?php
					wc_print_notice(
						esc_html__( 'Your browser does not support passkeys (WebAuthn). Please use a modern browser such as Chrome, Firefox, Safari, or Edge to manage passkeys.', 'authentry' ),
						'notice'
					);
					?>
				<?php elseif ( $is_frontend ) : ?>
					<p class="authentry-manage-not-supported" role="status">
						<?php esc_html_e( 'Your browser does not support passkeys (WebAuthn). Please use a modern browser such as Chrome, Firefox, Safari, or Edge to manage passkeys.', 'authentry' ); ?>
					</p>
				<?php else : ?>
					<div class="notice notice-warning inline">
						<p><?php esc_html_e( 'Your browser does not support passkeys (WebAuthn). Please use a modern browser such as Chrome, Firefox, Safari, or Edge to manage passkeys.', 'authentry' ); ?></p>
					</div>
				<?php endif; ?>
			</div>

			<?php if ( ! empty( $credentials ) ) : ?>
				<?php if ( $is_wc ) : ?>
					<table class="woocommerce-table woocommerce-MyAccount-passkeys shop_table shop_table_responsive account-passkeys-table" id="authentry-credentials-table">
				<?php else : ?>
					<table class="authentry-credentials-table<?php echo esc_attr( $is_admin ? ' widefat striped' : '' ); ?>" id="authentry-credentials-table">
				<?php endif; ?>
					<thead>
						<tr>
							<th class="woocommerce-MyAccount-passkeys__header-device" scope="col"><span class="nobr"><?php esc_html_e( 'Device Name', 'authentry' ); ?></span></th>
							<th class="woocommerce-MyAccount-passkeys__header-created" scope="col"><span class="nobr"><?php esc_html_e( 'Created', 'authentry' ); ?></span></th>
							<th class="woocommerce-MyAccount-passkeys__header-last-used" scope="col"><span class="nobr"><?php esc_html_e( 'Last Used', 'authentry' ); ?></span></th>
							<th class="woocommerce-MyAccount-passkeys__header-actions" scope="col"><span class="nobr"><?php esc_html_e( 'Actions', 'authentry' ); ?></span></th>
						</tr>
					</thead>
					<tbody>
						<?php foreach ( $credentials as $cred ) : ?>
							<tr class="woocommerce-MyAccount-passkeys__row" id="authentry-row-<?php echo esc_attr( $cred['id'] ); ?>" data-id="<?php echo esc_attr( $cred['id'] ); ?>">
								<td class="woocommerce-MyAccount-passkeys__cell-device authentry-device-name" data-title="<?php echo esc_attr__( 'Device Name', 'authentry' ); ?>">
									<span class="authentry-name-display"><?php echo esc_html( $cred['device_name'] ); ?></span>
									<input
										type="text"
										class="authentry-name-input authentry-is-hidden"
										value="<?php echo esc_attr( $cred['device_name'] ); ?>"
										maxlength="200"
										aria-label="<?php esc_attr_e( 'Device name', 'authentry' ); ?>"
									/>
									<?php $this->render_credential_details( $cred ); ?>
								</td>
								<td class="woocommerce-MyAccount-passkeys__cell-created" data-title="<?php echo esc_attr__( 'Created', 'authentry' ); ?>"><?php $this->render_relative_date( $cred['created_at'] ); ?></td>
								<td class="woocommerce-MyAccount-passkeys__cell-last-used" data-title="<?php echo esc_attr__( 'Last Used', 'authentry' ); ?>"><?php $this->render_relative_date( $cred['last_used_at'] ); ?></td>
								<td class="woocommerce-MyAccount-passkeys__cell-actions authentry-actions" data-title="<?php echo esc_attr__( 'Actions', 'authentry' ); ?>">
									<?php
									$wp_button_class = '';
									if ( $is_wc && function_exists( 'wc_wp_theme_get_element_class_name' ) ) {
										$theme_btn = wc_wp_theme_get_element_class_name( 'button' );
										$wp_button_class = $theme_btn ? ' ' . $theme_btn : '';
									}
									?>
									<?php if ( $is_wc ) : ?>
										<button
											type="button"
											class="woocommerce-button button authentry-rename-btn<?php echo esc_attr( $wp_button_class ); ?>"
											data-id="<?php echo esc_attr( $cred['id'] ); ?>"
										><?php esc_html_e( 'Rename', 'authentry' ); ?></button>
										<button
											type="button"
											class="woocommerce-button button authentry-delete-btn authentry-delete-btn--wc<?php echo esc_attr( $wp_button_class ); ?>"
											data-id="<?php echo esc_attr( $cred['id'] ); ?>"
										><?php esc_html_e( 'Delete', 'authentry' ); ?></button>
									<?php elseif ( $is_frontend ) : ?>
										<button
											type="button"
											class="authentry-btn authentry-btn--outline authentry-rename-btn"
											data-id="<?php echo esc_attr( $cred['id'] ); ?>"
										><?php esc_html_e( 'Rename', 'authentry' ); ?></button>
										<button
											type="button"
											class="authentry-btn authentry-delete-btn"
											data-id="<?php echo esc_attr( $cred['id'] ); ?>"
										><?php esc_html_e( 'Delete', 'authentry' ); ?></button>
									<?php else : ?>
										<button
											type="button"
											class="button button-small authentry-rename-btn"
											data-id="<?php echo esc_attr( $cred['id'] ); ?>"
										><?php esc_html_e( 'Rename', 'authentry' ); ?></button>
										<button
											type="button"
											class="button button-small button-link-delete authentry-delete-btn"
											data-id="<?php echo esc_attr( $cred['id'] ); ?>"
										><?php esc_html_e( 'Delete', 'authentry' ); ?></button>
									<?php endif; ?>
								</td>
							</tr>
						<?php endforeach; ?>
					</tbody>
				</table>
			<?php elseif ( $is_wc ) : ?>
				<div class="woocommerce-info authentry-wc-empty" id="authentry-no-credentials">
					<?php esc_html_e( 'No passkeys registered yet.', 'authentry' ); ?>
				</div>
			<?php else : ?>
				<p class="authentry-no-credentials" id="authentry-no-credentials">
					<?php esc_html_e( 'No passkeys registered yet.', 'authentry' ); ?>
				</p>
			<?php endif; ?>

			<?php if ( $is_other_user ) : ?>
				<p class="description authentry-other-user-note">
					<?php esc_html_e( 'Passkeys can only be added by the user on their own device.', 'authentry' ); ?>
				</p>
				<?php if ( $can_remove_all ) : ?>
					<p class="authentry-add-new">
						<button type="button" class="button button-secondary" id="authentry-remove-all-passkeys" data-user-id="<?php echo esc_attr( (string) $user->ID ); ?>">
							<?php esc_html_e( 'Remove all passkeys', 'authentry' ); ?>
						</button>
					</p>
				<?php endif; ?>
			<?php elseif ( $can_add ) : ?>
				<p class="<?php echo esc_attr( $is_wc ? 'authentry-wc-account-passkeys__actions' : 'authentry-add-new' ); ?>">
					<?php if ( $is_wc ) : ?>
						<?php
						$wc_btn_class = 'authentry-btn woocommerce-button button';
						if ( function_exists( 'wc_wp_theme_get_element_class_name' ) ) {
							$theme_btn = wc_wp_theme_get_element_class_name( 'button' );
							if ( $theme_btn ) {
								$wc_btn_class .= ' ' . $theme_btn;
							}
						}
						?>
						<button type="button" class="<?php echo esc_attr( $wc_btn_class ); ?>" id="authentry-register-new">
							<?php echo esc_html( authentry_get_register_button_text() ); ?>
						</button>
					<?php elseif ( $is_frontend ) : ?>
						<button type="button" class="authentry-btn" id="authentry-register-new">
							<?php echo esc_html( authentry_get_register_button_text() ); ?>
						</button>
					<?php else : ?>
						<button type="button" class="button button-primary" id="authentry-register-new">
							<?php echo esc_html( authentry_get_register_button_text() ); ?>
						</button>
					<?php endif; ?>
				</p>
			<?php elseif ( $count >= $max ) : ?>
				<?php if ( $is_wc ) : ?>
					<?php
					wc_print_notice(
						esc_html__( 'You have reached the maximum number of passkeys.', 'authentry' ),
						'notice'
					);
					?>
				<?php elseif ( $is_frontend ) : ?>
					<p class="authentry-manage-limit-notice">
						<?php esc_html_e( 'You have reached the maximum number of passkeys.', 'authentry' ); ?>
					</p>
				<?php else : ?>
					<p class="description">
						<?php esc_html_e( 'You have reached the maximum number of passkeys.', 'authentry' ); ?>
					</p>
				<?php endif; ?>
			<?php endif; ?>

			<input type="hidden" id="authentry-profile-nonce" value="<?php echo esc_attr( wp_create_nonce( 'wp_rest' ) ); ?>" />
		</div>
		<?php
	}

	/**
	 * Output the provider name (for renamed passkeys) and the status badges of one passkey.
	 *
	 * @since  1.3.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  array $cred Credential row.
	 * @return void
	 */
	private function render_credential_details( array $cred ): void {
		$provider = Authentry_Authenticator_Catalog::get_name( (string) $cred['aaguid'] );

		if ( '' !== $provider && $provider !== (string) $cred['device_name'] ) {
			printf( '<small class="authentry-provider-name">%s</small>', esc_html( $provider ) );
		}

		$badges     = [];
		$transports = explode( ',', (string) $cred['transports'] );
		$attachment = (string) $cred['authenticator_attachment'];
		// Phones used through a QR code are cross-platform + hybrid, so usb/nfc is required.
		$is_security_key = 'cross-platform' === $attachment && (bool) array_intersect( [ 'usb', 'nfc' ], $transports );
		// Rows from before 1.3.0 have no metadata, so nothing can be claimed about them.
		$has_metadata = '' !== (string) $cred['transports'] || '' !== $attachment;

		if ( (int) $cred['backup_state'] ) {
			$badges['synced'] = __( 'Synced', 'authentry' );
		}

		if ( $is_security_key ) {
			$badges['key'] = __( 'Security key', 'authentry' );
		} elseif ( $has_metadata && ! (int) $cred['backup_eligible'] ) {
			$badges['device'] = __( 'This device only', 'authentry' );
		}

		if ( empty( $badges ) ) {
			return;
		}

		echo '<span class="authentry-badges">';
		foreach ( $badges as $type => $label ) {
			printf( '<span class="authentry-badge authentry-badge--%1$s">%2$s</span>', esc_attr( $type ), esc_html( $label ) );
		}
		echo '</span>';
	}

	/**
	 * Output a date as relative time, with the exact date as a tooltip.
	 *
	 * @since  1.3.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $mysql_date MySQL DATETIME string (UTC).
	 * @return void
	 */
	private function render_relative_date( string $mysql_date ): void {
		$timestamp = '0000-00-00 00:00:00' === $mysql_date ? false : strtotime( $mysql_date . ' UTC' );

		if ( '' === $mysql_date || false === $timestamp ) {
			echo esc_html( $this->format_date( $mysql_date ) );
			return;
		}

		printf(
			'<time datetime="%1$s" title="%2$s">%3$s</time>',
			esc_attr( gmdate( 'c', $timestamp ) ),
			esc_attr( $this->format_date( $mysql_date ) ),
			esc_html(
				sprintf(
					/* translators: %s: human-readable time difference, e.g. "3 days" */
					__( '%s ago', 'authentry' ),
					human_time_diff( $timestamp )
				)
			)
		);
	}

	/**
	 * Format a MySQL datetime string for display.
	 *
	 * @since  1.0.0
	 * @param  string $mysql_date MySQL DATETIME string (UTC).
	 * @return string             Localised formatted date/time string.
	 */
	private function format_date( string $mysql_date ): string {
		if ( empty( $mysql_date ) || '0000-00-00 00:00:00' === $mysql_date ) {
			return __( 'Never', 'authentry' );
		}

		$timestamp = strtotime( $mysql_date . ' UTC' );
		if ( false === $timestamp ) {
			return esc_html( $mysql_date );
		}

		$format = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );

		return wp_date( $format, $timestamp );
	}
}
