<?php
/**
 * Full CBOR (Concise Binary Object Representation) decoder.
 *
 * Implements RFC 7049 major types 0-7. Used to decode WebAuthn
 * attestationObject and credentialPublicKey data.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */

defined( 'ABSPATH' ) || exit;

/**
 * CBOR decoder class.
 *
 * All decoding is offset-based: the public decode() entry point
 * accepts a raw binary string and returns a PHP native value.
 *
 * Supported major types:
 *   0 - Unsigned integer
 *   1 - Negative integer
 *   2 - Byte string (returned as PHP binary string)
 *   3 - Text string (returned as PHP string)
 *   4 - Array (returned as PHP array)
 *   5 - Map (returned as PHP associative array)
 *   6 - Tag (tag value read and discarded; wrapped item decoded)
 *   7 - Simple values: true, false, null; IEEE 754 floats
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_CBOR {

	/**
	 * Decode a CBOR-encoded binary string into a PHP value.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $data Raw binary CBOR data.
	 * @return mixed        Decoded PHP value.
	 * @throws \Exception   On malformed or unsupported CBOR input.
	 */
	public function decode( string $data ) {
		$offset = 0;
		$value  = $this->decode_item( $data, $offset );
		return $value;
	}

	/**
	 * Recursively decode a single CBOR data item starting at $offset.
	 *
	 * $offset is passed by reference and is advanced past the decoded item
	 * on each call.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $data   Raw binary CBOR data.
	 * @param  int    $offset Current byte offset (passed by reference).
	 * @return mixed          Decoded PHP value.
	 * @throws \Exception     On malformed input or unsupported features.
	 */
	private function decode_item( string $data, int &$offset ) {
		$length = strlen( $data );

		if ( $offset >= $length ) {
			throw new \Exception( '[Authentry] CBOR: Unexpected end of data at offset ' . $offset );
		}

		$initial_byte = ord( $data[ $offset ] );
		$offset++;

		$major_type      = ( $initial_byte >> 5 ) & 0x07;
		$additional_info = $initial_byte & 0x1F;

		$argument = $this->read_argument( $data, $offset, $additional_info );

		switch ( $major_type ) {
			case 0:
				return $this->decode_unsigned_int( $argument );
			case 1:
				return $this->decode_negative_int( $argument );
			case 2:
				return $this->decode_byte_string( $data, $offset, $argument );
			case 3:
				return $this->decode_text_string( $data, $offset, $argument );
			case 4:
				return $this->decode_array( $data, $offset, $argument );
			case 5:
				return $this->decode_map( $data, $offset, $argument );
			case 6:
				return $this->decode_tag( $data, $offset, $argument );
			case 7:
				return $this->decode_simple_float( $data, $offset, $additional_info, $argument );
			default:
				throw new \Exception( '[Authentry] CBOR: Unknown major type ' . $major_type );
		}
	}

	/**
	 * Read the argument value (count/length/value) based on additional info bits.
	 *
	 * Per RFC 7049 Section 2.1:
	 *   0-23:  value is the additional info itself
	 *   24:    following 1 byte is the value
	 *   25:    following 2 bytes (big-endian uint16)
	 *   26:    following 4 bytes (big-endian uint32)
	 *   27:    following 8 bytes (big-endian uint64)
	 *   31:    indefinite length (not supported here)
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $data            Raw binary data.
	 * @param  int    $offset          Current offset (passed by reference).
	 * @param  int    $additional_info The low 5 bits of the initial byte.
	 * @return int|float               The decoded argument value.
	 * @throws \Exception              On unsupported or truncated input.
	 */
	private function read_argument( string $data, int &$offset, int $additional_info ) {
		if ( $additional_info <= 23 ) {
			return $additional_info;
		}

		switch ( $additional_info ) {
			case 24:
				return $this->read_uint( $data, $offset, 1 );
			case 25:
				return $this->read_uint( $data, $offset, 2 );
			case 26:
				return $this->read_uint( $data, $offset, 4 );
			case 27:
				return $this->read_uint( $data, $offset, 8 );
			case 31:
				throw new \Exception( '[Authentry] CBOR: Indefinite-length items are not supported.' );
			default:
				throw new \Exception( '[Authentry] CBOR: Reserved additional info value: ' . $additional_info );
		}
	}

	/**
	 * Read an unsigned integer of 1, 2, 4, or 8 bytes from the data.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $data   Raw binary data.
	 * @param  int    $offset Current offset (passed by reference).
	 * @param  int    $bytes  Number of bytes to read (1, 2, 4, or 8).
	 * @return int|float       The decoded unsigned integer.
	 * @throws \Exception      On truncated data.
	 */
	private function read_uint( string $data, int &$offset, int $bytes ) {
		if ( $offset + $bytes > strlen( $data ) ) {
			throw new \Exception( '[Authentry] CBOR: Not enough bytes to read uint' . ( $bytes * 8 ) );
		}

		$slice = substr( $data, $offset, $bytes );
		$offset += $bytes;

		switch ( $bytes ) {
			case 1:
				return ord( $slice[0] );
			case 2:
				return ( ord( $slice[0] ) << 8 ) | ord( $slice[1] );
			case 4:
				return ( ( ord( $slice[0] ) << 24 )
					| ( ord( $slice[1] ) << 16 )
					| ( ord( $slice[2] ) << 8 )
					| ord( $slice[3] ) ) & 0xFFFFFFFF;
			case 8:
				return $this->read_uint64( $slice );
			default:
				throw new \Exception( '[Authentry] CBOR: Unsupported uint width: ' . $bytes );
		}
	}

	/**
	 * Read a 64-bit unsigned integer from an 8-byte string.
	 *
	 * PHP does not have a native uint64 type. We use GMP if available,
	 * otherwise we build a float (which loses precision for very large values,
	 * but is acceptable for WebAuthn sign-count which stays small).
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $bytes 8-byte big-endian binary string.
	 * @return int|float      The decoded value.
	 */
	private function read_uint64( string $bytes ) {
		$hi = ( ord( $bytes[0] ) << 24 )
			| ( ord( $bytes[1] ) << 16 )
			| ( ord( $bytes[2] ) << 8 )
			| ord( $bytes[3] );

		$lo = ( ord( $bytes[4] ) << 24 )
			| ( ord( $bytes[5] ) << 16 )
			| ( ord( $bytes[6] ) << 8 )
			| ord( $bytes[7] );

		return ( (float) ( $hi & 0xFFFFFFFF ) ) * 4294967296.0 + (float) ( $lo & 0xFFFFFFFF );
	}

	/**
	 * Decode a major-type-0 unsigned integer.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int|float $argument The resolved argument value.
	 * @return int|float           The unsigned integer.
	 */
	private function decode_unsigned_int( $argument ) {
		return $argument;
	}

	/**
	 * Decode a major-type-1 negative integer.
	 *
	 * Per RFC 7049: value = -1 - argument.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  int|float $argument The resolved argument value.
	 * @return int|float           The negative integer.
	 */
	private function decode_negative_int( $argument ) {
		return -1 - $argument;
	}

	/**
	 * Decode a major-type-2 definite-length byte string.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string    $data   Raw binary data.
	 * @param  int       $offset Current offset (passed by reference).
	 * @param  int|float $length Number of bytes to read.
	 * @return string            The raw byte string.
	 * @throws \Exception        On truncated data.
	 */
	private function decode_byte_string( string $data, int &$offset, $length ) {
		$len = (int) $length;
		if ( $offset + $len > strlen( $data ) ) {
			throw new \Exception( '[Authentry] CBOR: Byte string length exceeds data length at offset ' . $offset );
		}
		$slice   = substr( $data, $offset, $len );
		$offset += $len;
		return $slice;
	}

	/**
	 * Decode a major-type-3 definite-length text string.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string    $data   Raw binary data.
	 * @param  int       $offset Current offset (passed by reference).
	 * @param  int|float $length Number of bytes to read.
	 * @return string            The UTF-8 text string.
	 * @throws \Exception        On truncated data.
	 */
	private function decode_text_string( string $data, int &$offset, $length ) {
		return $this->decode_byte_string( $data, $offset, $length );
	}

	/**
	 * Decode a major-type-4 definite-length array.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string    $data   Raw binary data.
	 * @param  int       $offset Current offset (passed by reference).
	 * @param  int|float $count  Number of items in the array.
	 * @return array              The decoded PHP array.
	 * @throws \Exception         On malformed items.
	 */
	private function decode_array( string $data, int &$offset, $count ) {
		$result = [];
		$n      = (int) $count;
		for ( $i = 0; $i < $n; $i++ ) {
			$result[] = $this->decode_item( $data, $offset );
		}
		return $result;
	}

	/**
	 * Decode a major-type-5 definite-length map.
	 *
	 * Keys may be integers or strings; returned as a PHP associative array.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string    $data   Raw binary data.
	 * @param  int       $offset Current offset (passed by reference).
	 * @param  int|float $count  Number of key-value pairs.
	 * @return array              The decoded PHP associative array.
	 * @throws \Exception         On malformed items.
	 */
	private function decode_map( string $data, int &$offset, $count ) {
		$result = [];
		$n      = (int) $count;
		for ( $i = 0; $i < $n; $i++ ) {
			$key   = $this->decode_item( $data, $offset );
			$value = $this->decode_item( $data, $offset );
			$result[ (string) $key ] = $value;
		}
		return $result;
	}

	/**
	 * Decode a major-type-6 tagged data item.
	 *
	 * The tag number is read and discarded; the wrapped item is decoded and returned.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string    $data   Raw binary data.
	 * @param  int       $offset Current offset (passed by reference).
	 * @param  int|float $tag    The tag number (ignored).
	 * @return mixed              The decoded wrapped item.
	 * @throws \Exception         On malformed wrapped item.
	 */
	private function decode_tag( string $data, int &$offset, $tag ) {
		return $this->decode_item( $data, $offset );
	}

	/**
	 * Decode major-type-7 simple values and floats.
	 *
	 * Handles:
	 *   20 → false
	 *   21 → true
	 *   22 → null
	 *   25 → IEEE 754 half-precision float
	 *   26 → IEEE 754 single-precision float
	 *   27 → IEEE 754 double-precision float
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string    $data            Raw binary data.
	 * @param  int       $offset          Current offset (passed by reference).
	 * @param  int       $additional_info Low 5 bits of the initial byte.
	 * @param  int|float $argument        Resolved argument value.
	 * @return mixed                      PHP bool, null, or float.
	 * @throws \Exception                 On unrecognised simple value.
	 */
	private function decode_simple_float(
		string $data,
		int &$offset,
		int $additional_info,
		$argument
	) {
		switch ( $additional_info ) {
			case 20:
				return false;
			case 21:
				return true;
			case 22:
				return null;
			case 25:
				return $this->decode_half_float( $data, $offset - 2 );
			case 26:
				return $this->decode_single_float( $data, $offset - 4 );
			case 27:
				return $this->decode_double_float( $data, $offset - 8 );
			default:
				throw new \Exception( '[Authentry] CBOR: Unsupported simple value: ' . $additional_info );
		}
	}

	/**
	 * Decode a 16-bit IEEE 754 half-precision float.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $data   Raw binary data.
	 * @param  int    $offset Byte position of the 2 float bytes.
	 * @return float           Decoded float value.
	 */
	private function decode_half_float( string $data, int $offset ): float {
		$half = ( ord( $data[ $offset ] ) << 8 ) | ord( $data[ $offset + 1 ] );

		$exp  = ( $half >> 10 ) & 0x1F;
		$mant = $half & 0x3FF;
		$sign = ( $half >> 15 ) ? -1.0 : 1.0;

		if ( 0 === $exp ) {
			$value = $sign * ( $mant / 1024.0 ) * ( 2 ** -14 );
		} elseif ( 31 === $exp ) {
			$value = 0 === $mant ? $sign * INF : NAN;
		} else {
			$value = $sign * ( 1.0 + $mant / 1024.0 ) * ( 2 ** ( $exp - 15 ) );
		}

		return $value;
	}

	/**
	 * Decode a 32-bit IEEE 754 single-precision float.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $data   Raw binary data.
	 * @param  int    $offset Byte position of the 4 float bytes.
	 * @return float           Decoded float value.
	 */
	private function decode_single_float( string $data, int $offset ): float {
		$packed = substr( $data, $offset, 4 );
		$result = unpack( 'G', $packed );
		return (float) $result[1];
	}

	/**
	 * Decode a 64-bit IEEE 754 double-precision float.
	 *
	 * @since  1.0.0
	 * @author Hossein <hi@hossein.uk>
	 *
	 * @param  string $data   Raw binary data.
	 * @param  int    $offset Byte position of the 8 float bytes.
	 * @return float           Decoded float value.
	 */
	private function decode_double_float( string $data, int $offset ): float {
		$packed = substr( $data, $offset, 8 );
		$result = unpack( 'E', $packed );
		return (float) $result[1];
	}
}
