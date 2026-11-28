<?php
/**
 * Uninstall Authentry.
 *
 * Removes all plugin data when the plugin is deleted from WordPress admin.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 * @updated    1.2.0
 */

// Security check - only run during uninstall.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;

require_once dirname( __FILE__ ) . '/includes/class-authentry-settings.php';

// Check if user opted in to remove all data.
$remove_data = authentry_get( 'remove_data_on_uninstall', '0' );

if ( '1' !== $remove_data ) {
	return;
}

// Drop the credentials table.
$table_name = $wpdb->prefix . 'authentry_credentials';
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
$wpdb->query( "DROP TABLE IF EXISTS `{$table_name}`" );

// Grouped settings options (public, features, security including 1.2.0 keys).
Authentry_Settings::delete_all();

delete_option( 'authentry_version' );
delete_option( 'authentry_db_version' );

// Delete all Authentry user meta keys used by the plugin.
$user_meta_keys = [
	'authentry_has_passkey',
	'authentry_webauthn_user_handle',
	'authentry_passkey_reminder_dismissed',
	'authentry_passkey_reminder_dismissed_at',
	'authentry_dismiss_proxy_notice',
	'authentry_password_login_verified',
];

foreach ( $user_meta_keys as $meta_key ) {
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	$wpdb->delete(
		$wpdb->usermeta,
		[ 'meta_key' => $meta_key ],
		[ '%s' ]
	);
}

// Delete all transients with our prefix.
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query(
	$wpdb->prepare(
		"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
		'_transient_authentry_%',
		'_transient_timeout_authentry_%'
	)
);
