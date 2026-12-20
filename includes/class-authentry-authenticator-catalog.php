<?php
/**
 * Looks up passkey provider names by AAGUID.
 *
 * @package Authentry
 * @since      1.3.0
 * @author     Hossein <hi@hossein.uk>
 */

defined( 'ABSPATH' ) || exit;

/**
 * Authenticator catalog.
 *
 * @since  1.3.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Authenticator_Catalog {

	/**
	 * Loaded catalog for this request.
	 *
	 * @since 1.3.0
	 * @var   array<string, string>|null
	 */
	private static $catalog = null;

	/**
	 * Provider name for an AAGUID.
	 *
	 * @since  1.3.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $aaguid Formatted AAGUID (8-4-4-4-12).
	 * @return string         Provider name, or an empty string when unknown.
	 */
	public static function get_name( string $aaguid ): string {
		if ( null === self::$catalog ) {
			$catalog = require AUTHENTRY_PLUGIN_DIR . 'includes/data/aaguid-catalog.php';

			/**
			 * Filter the AAGUID => provider name catalog.
			 *
			 * @since 1.3.0
			 *
			 * @param array<string, string> $catalog Lowercase AAGUID => name.
			 */
			$filtered      = apply_filters( 'authentry_aaguid_catalog', $catalog );
			self::$catalog = is_array( $filtered ) ? $filtered : $catalog;
		}

		$aaguid = strtolower( $aaguid );

		return isset( self::$catalog[ $aaguid ] ) && is_string( self::$catalog[ $aaguid ] ) ? self::$catalog[ $aaguid ] : '';
	}
}
