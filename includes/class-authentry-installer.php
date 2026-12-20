<?php
/**
 * Handles plugin activation, deactivation, database tables, and upgrades.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */

defined( 'ABSPATH' ) || exit;

/**
 * Installer class — manages DB schema, default options, and version migrations.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Installer {

	/**
	 * Database schema / migration version.
	 *
	 * Bumped whenever schema or data migrations change. Compared against the
	 * `authentry_db_version` option on every request via {@see maybe_upgrade()}.
	 *
	 * @since 1.0.0
	 * @var   string
	 */
	public const DB_VERSION = '1.3.0';

	/**
	 * Transient key used as a short-lived upgrade lock.
	 *
	 * @since 1.2.0
	 * @var   string
	 */
	private const UPGRADING_TRANSIENT = 'authentry_upgrading';

	/**
	 * Run activation tasks for a single site or the whole network.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  bool $network_wide Whether this is a network-wide activation.
	 * @return void
	 */
	public function activate( $network_wide = false ): void {
		// Network activation: create tables and defaults on every existing site.
		if ( is_multisite() && $network_wide ) {
			$site_ids = get_sites(
				[
					'fields' => 'ids',
					'number' => 0,
				]
			);

			foreach ( $site_ids as $site_id ) {
				switch_to_blog( (int) $site_id );
				self::install_site();
				restore_current_blog();
			}

			return;
		}

		// Single-site (or per-site) activation.
		self::install_site();
	}

	/**
	 * Create tables, defaults, and run pending migrations for the current site.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public static function install_site(): void {
		self::create_tables();
		Authentry_Settings::install_defaults();

		// Run any migrations whose version is newer than what is stored.
		$installed = (string) get_option( 'authentry_db_version', '' );

		try {
			self::run_migrations( $installed );
		} catch ( \Throwable $e ) {
			// Activation must never fatal; leaving the version behind lets maybe_upgrade() retry.
			authentry_log(
				'Activation migration failed',
				[
					'error'     => $e->getMessage(),
					'installed' => $installed,
					'target'    => self::DB_VERSION,
				]
			);
			return;
		}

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
		// Flush rewrite rules; data is preserved on deactivation.
		flush_rewrite_rules();
	}

	/**
	 * Lazily upgrade the current site when the plugin code is newer than the DB.
	 *
	 * Hooked on `plugins_loaded` at priority 5 so migrations finish before REST
	 * routes and settings consumers run. Cheap no-op when already current.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public static function maybe_upgrade(): void {
		// Ensure settings class is available (may run before authentry_init).
		if ( ! class_exists( 'Authentry_Settings', false ) ) {
			require_once AUTHENTRY_PLUGIN_DIR . 'includes/class-authentry-settings.php';
		}

		$installed = (string) get_option( 'authentry_db_version', '' );

		// Fast path: already on the current schema version.
		if ( '' !== $installed && version_compare( $installed, self::DB_VERSION, '>=' ) ) {
			// Keep the display/version option aligned when only the plugin header bumped.
			if ( (string) get_option( 'authentry_version', '' ) !== AUTHENTRY_VERSION ) {
				update_option( 'authentry_version', AUTHENTRY_VERSION );
			}
			return;
		}

		// Another request is already upgrading; avoid concurrent migrations.
		if ( get_transient( self::UPGRADING_TRANSIENT ) ) {
			return;
		}

		set_transient( self::UPGRADING_TRANSIENT, 1, 5 * MINUTE_IN_SECONDS );

		try {
			// dbDelta is idempotent and adds missing columns safely.
			self::create_tables();
			Authentry_Settings::install_defaults();

			// Ordered migrations for versions between installed and current.
			self::run_migrations( $installed );

			update_option( 'authentry_version', AUTHENTRY_VERSION );
			update_option( 'authentry_db_version', self::DB_VERSION );

			delete_transient( self::UPGRADING_TRANSIENT );
		} catch ( \Throwable $e ) {
			// Never fatal the front end; log for debugging when enabled.
			// The lock is left to expire so a broken database is not retried on every request.
			authentry_log(
				'Upgrade failed',
				[
					'error'     => $e->getMessage(),
					'installed' => $installed,
					'target'    => self::DB_VERSION,
				]
			);
		}
	}

	/**
	 * Create plugin tables for a newly created multisite blog when network-active.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  \WP_Site $new_site Newly initialized site object.
	 * @return void
	 */
	public static function on_initialize_site( $new_site ): void {
		// Only act when the plugin is network-activated.
		if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		if ( ! is_plugin_active_for_network( AUTHENTRY_PLUGIN_BASENAME ) ) {
			return;
		}

		$blog_id = 0;

		if ( $new_site instanceof \WP_Site ) {
			$blog_id = (int) $new_site->blog_id;
		} elseif ( is_numeric( $new_site ) ) {
			// Older signatures may pass a blog ID.
			$blog_id = (int) $new_site;
		}

		if ( $blog_id <= 0 ) {
			return;
		}

		switch_to_blog( $blog_id );
		self::install_site();
		restore_current_blog();
	}

	/**
	 * Create plugin database tables using dbDelta().
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	public static function create_tables(): void {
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
			transports VARCHAR(255) NOT NULL DEFAULT '',
			backup_eligible TINYINT(1) NOT NULL DEFAULT 0,
			backup_state TINYINT(1) NOT NULL DEFAULT 0,
			authenticator_attachment VARCHAR(20) NOT NULL DEFAULT '',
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
	 * Ordered map of version => migration callback.
	 *
	 * Each callback runs once when upgrading from a lower installed version.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return array<string, callable> Version string => callable.
	 */
	private static function get_migrations(): array {
		return [
			'1.2.0' => [ self::class, 'migrate_1_2_0' ],
			'1.3.0' => [ self::class, 'migrate_1_3_0' ],
		];
	}

	/**
	 * Run every migration whose version is greater than $installed and <= DB_VERSION.
	 *
	 * Updates `authentry_db_version` after each successful migration so a mid-run
	 * failure can resume from the last completed step.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $installed Currently stored DB version (may be empty).
	 * @return void
	 */
	private static function run_migrations( string $installed ): void {
		$migrations = self::get_migrations();

		// Ensure ascending version order regardless of array definition order.
		uksort( $migrations, 'version_compare' );

		foreach ( $migrations as $version => $callback ) {
			// Skip migrations already applied or beyond the current target.
			if ( '' !== $installed && version_compare( $version, $installed, '<=' ) ) {
				continue;
			}

			if ( version_compare( $version, self::DB_VERSION, '>' ) ) {
				continue;
			}

			// Invoke the migration callback for this version.
			call_user_func( $callback );

			// Persist progress after each successful migration.
			update_option( 'authentry_db_version', $version );
			$installed = $version;
		}
	}

	/**
	 * Migration for 1.2.0: seed defaults for new settings introduced in this release.
	 *
	 * New option keys are normally resolved via get_defaults_*() fallbacks. This
	 * migration is the place for one-time data fixes (e.g. Cloudflare IP auto-detect
	 * in T4). Kept as a dedicated step so later versions can chain after it.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 */
	private static function migrate_1_2_0(): void {
		// Preserve Cloudflare visitor IPs for sites that previously trusted CF headers.
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		$cf     = isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ) : '';

		if ( '' === $cf || '' === $remote ) {
			return;
		}

		$file = AUTHENTRY_PLUGIN_DIR . 'includes/data/cloudflare-ips.php';
		if ( file_exists( $file ) ) {
			require_once $file;
		}

		// Static CIDR helper lives on Authentry_Auth (may run before authentry_init).
		if ( ! class_exists( 'Authentry_Auth', false ) ) {
			require_once AUTHENTRY_PLUGIN_DIR . 'includes/class-authentry-auth.php';
		}

		$cidrs = function_exists( 'authentry_get_cloudflare_ip_ranges' ) ? authentry_get_cloudflare_ip_ranges() : [];
		if ( empty( $cidrs ) || ! Authentry_Auth::ip_in_cidrs( $remote, $cidrs ) ) {
			return;
		}

		$option = get_option( Authentry_Settings::OPTION_SECURITY, [] );
		if ( ! is_array( $option ) ) {
			$option = [];
		}

		// Only auto-set when the admin has never chosen an IP source.
		if ( ! empty( $option['ip_source'] ) && 'remote_addr' !== $option['ip_source'] ) {
			return;
		}

		$option['ip_source'] = 'cloudflare';
		update_option( Authentry_Settings::OPTION_SECURITY, $option, false );
		Authentry_Settings::bust_group_cache( Authentry_Settings::GROUP_SECURITY );
	}

	/**
	 * Migration for 1.3.0: verify that the passkey metadata columns exist.
	 *
	 * dbDelta() adds the columns but does not report failures, so the version
	 * must not be bumped unless they are really there.
	 *
	 * @since  1.3.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @return void
	 *
	 * @throws \RuntimeException When a column is missing.
	 */
	private static function migrate_1_3_0(): void {
		global $wpdb;

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Table name built from $wpdb->prefix.
		$columns = (array) $wpdb->get_col( "SHOW COLUMNS FROM {$wpdb->prefix}authentry_credentials", 0 );

		foreach ( [ 'transports', 'backup_eligible', 'backup_state', 'authenticator_attachment' ] as $column ) {
			if ( ! in_array( $column, $columns, true ) ) {
				throw new \RuntimeException( 'Missing database column: ' . $column );
			}
		}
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
