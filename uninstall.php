<?php
/**
 * Uninstall Authentry.
 *
 * Removes all plugin data when the plugin is deleted from WordPress admin.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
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

Authentry_Settings::delete_all();

delete_option( 'authentry_version' );
delete_option( 'authentry_db_version' );

// Delete all transients with our prefix.
// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
$wpdb->query(
    $wpdb->prepare(
        "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
        '_transient_authentry_%',
        '_transient_timeout_authentry_%'
    )
);
