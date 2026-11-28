<?php
/**
 * Cloudflare published IP ranges used when ip_source = cloudflare.
 *
 * Source: https://www.cloudflare.com/ips-v4/ and https://www.cloudflare.com/ips-v6/
 * Retrieved: 2026-11-28. Update manually when Cloudflare publishes changes.
 *
 * @package Authentry
 * @since   1.2.0
 * @author  Hossein <hi@hossein.uk>
 */

defined( 'ABSPATH' ) || exit;

/**
 * Return Cloudflare IPv4 and IPv6 CIDR ranges.
 *
 * @since  1.2.0
 * @author Hossein <hi@hossein.uk>
 *
 * @return string[] List of CIDR strings.
 */
function authentry_get_cloudflare_ip_ranges(): array {
	return [
		// IPv4 (https://www.cloudflare.com/ips-v4/).
		'173.245.48.0/20',
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'141.101.64.0/18',
		'108.162.192.0/18',
		'190.93.240.0/20',
		'188.114.96.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'162.158.0.0/15',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'172.64.0.0/13',
		'131.0.72.0/22',
		// IPv6 (https://www.cloudflare.com/ips-v6/).
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	];
}
