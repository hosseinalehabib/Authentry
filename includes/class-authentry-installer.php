<?php
/**
 * Handles plugin activation, deactivation, and database table creation.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */

defined( 'ABSPATH' ) || exit;

/**
 * Installer class — manages DB schema and default options.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Installer {

    /**
     * Database schema version.
     *
     * @since 1.0.0
     * @var   string
     */
    private const DB_VERSION = '1.0.0';

    /**
     * Run activation tasks: create DB table, set default options.
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @return void
     */
    public function activate(): void {
        $this->create_tables();
        $this->set_default_options();
        update_option( 'authentry_version', AUTHENTRY_VERSION );
        update_option( 'authentry_db_version', self::DB_VERSION );
    }

    /**
     * Run deactivation tasks.
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @return void
     */
    public function deactivate(): void {
        // Flush rewrite rules, etc. Data is preserved on deactivation.
        flush_rewrite_rules();
    }

    /**
     * Create plugin database tables using dbDelta().
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @return void
     */
    private function create_tables(): void {
        global $wpdb;

        $table_name      = $wpdb->prefix . 'authentry_credentials';
        $charset_collate = $wpdb->get_charset_collate();

        $sql = "CREATE TABLE {$table_name} (
            id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
            user_id BIGINT UNSIGNED NOT NULL,
            credential_id VARCHAR(512) NOT NULL,
            public_key TEXT NOT NULL,
            sign_count BIGINT UNSIGNED NOT NULL DEFAULT 0,
            device_name VARCHAR(255) NOT NULL DEFAULT 'My Device',
            aaguid VARCHAR(36) NOT NULL DEFAULT '',
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_used_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY  (id),
            UNIQUE KEY credential_id (credential_id(512)),
            KEY user_id (user_id)
        ) {$charset_collate};";

        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        dbDelta( $sql );
    }

    /**
     * Set plugin default options if they don't already exist.
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @return void
     */
    private function set_default_options(): void {
        Authentry_Settings::install_defaults();
    }
}

/**
 * Default RP ID derived from the site URL host (no settings DB read).
 *
 * Used for install defaults and sanitization fallbacks so we never call
 * {@see authentry_get()} while building security defaults (that would recurse).
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return string Hostname only, or empty string when the URL has no host.
 */
function authentry_get_default_rp_id(): string {
	$parsed = wp_parse_url( get_site_url() );

	return isset( $parsed['host'] ) ? (string) $parsed['host'] : '';
}

/**
 * Effective RP ID (Relying Party ID): saved security setting or site host default.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return string Sanitized RP ID (domain only).
 */
function authentry_get_rp_id(): string {
	$option_name = class_exists( 'Authentry_Settings' )
		? Authentry_Settings::OPTION_SECURITY
		: 'authentry_settings_security';

	$stored = get_option( $option_name, false );

	if ( is_array( $stored ) && ! empty( $stored['rp_id'] ) ) {
		return sanitize_text_field( (string) $stored['rp_id'] );
	}

	return authentry_get_default_rp_id();
}