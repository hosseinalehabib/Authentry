<?php
/**
 * Fixed-window rate limiter for Authentry REST endpoints.
 *
 * Uses object-cache increment when an external object cache is available;
 * otherwise falls back to per-slot transients (small races are acceptable).
 *
 * @package Authentry
 * @since   1.2.0
 * @author  Hossein <hi@hossein.uk>
 */

defined( 'ABSPATH' ) || exit;

/**
 * Rate limiter service.
 *
 * @since  1.2.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Rate_Limiter {

	/**
	 * Record a hit against a named bucket for a subject (usually an IP).
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $bucket  Logical bucket name (e.g. auth_challenge).
	 * @param  string $subject Client identifier (IP).
	 * @param  int    $max     Maximum allowed hits in the window.
	 * @param  int    $window  Window length in seconds.
	 * @return array{allowed:bool,retry_after:int}
	 */
	public function hit( string $bucket, string $subject, int $max, int $window ): array {
		$bucket  = sanitize_key( $bucket );
		$subject = sanitize_text_field( $subject );
		$max     = max( 1, $max );
		$window  = max( 1, $window );

		/**
		 * Filter rate limit max and window for a bucket.
		 *
		 * @since 1.2.0
		 *
		 * @param int    $max    Maximum hits.
		 * @param int    $window Window seconds.
		 * @param string $bucket Bucket name.
		 */
		$filtered = apply_filters( 'authentry_rate_limit', [ 'max' => $max, 'window' => $window ], $bucket );
		if ( is_array( $filtered ) ) {
			$max    = isset( $filtered['max'] ) ? max( 1, (int) $filtered['max'] ) : $max;
			$window = isset( $filtered['window'] ) ? max( 1, (int) $filtered['window'] ) : $window;
		}

		// Fixed window slot so the counter always resets when the slot rolls.
		$slot = (int) floor( time() / $window );
		$key  = 'authentry_rl_' . $bucket . '_' . md5( $subject ) . '_' . $slot;

		$count = $this->increment( $key, $window );

		if ( $count > $max ) {
			$retry_after = ( ( $slot + 1 ) * $window ) - time();
			$retry_after = max( 1, $retry_after );

			/**
			 * Fires when a client is rate-limited.
			 *
			 * @since 1.2.0
			 *
			 * @param string $bucket Bucket name.
			 * @param string $ip     Client IP / subject.
			 */
			do_action( 'authentry_rate_limited', $bucket, $subject );

			return [
				'allowed'     => false,
				'retry_after' => $retry_after,
			];
		}

		return [
			'allowed'     => true,
			'retry_after' => 0,
		];
	}

	/**
	 * Increment a counter for the key, creating it at 1 when missing.
	 *
	 * @since  1.2.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $key    Cache / transient key.
	 * @param  int    $window TTL in seconds.
	 * @return int            Current count after increment.
	 */
	private function increment( string $key, int $window ): int {
		// Persistent object cache: atomic add-then-incr.
		if ( wp_using_ext_object_cache() ) {
			$group = 'authentry_rl';
			wp_cache_add( $key, 0, $group, $window );
			$new = wp_cache_incr( $key, 1, $group );
			if ( false !== $new ) {
				return (int) $new;
			}
		}

		// Transient fallback: slot is in the key so expiry is natural.
		$count = (int) get_transient( $key );
		$next  = $count + 1;
		set_transient( $key, $next, $window );

		return $next;
	}
}
