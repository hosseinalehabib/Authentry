<?php
/**
 * Cryptographic operations for WebAuthn signature verification.
 *
 * Implements ES256 (ECDSA P-256) and RS256 (RSA-PKCS1) signature
 * verification using PHP's openssl extension. Includes full ASN.1/DER
 * encoding helpers to produce valid PEM public keys from COSE key maps.
 *
 * @package Authentry
 * @since      1.0.0
 * @author     Hossein <hi@hossein.uk>
 */

defined( 'ABSPATH' ) || exit;

/**
 * Crypto class — handles signature verification and key encoding.
 *
 * @since  1.0.0
 * @author Hossein <hi@hossein.uk>
 */
class Authentry_Crypto {

    // -------------------------------------------------------------------------
    // Public API
    // -------------------------------------------------------------------------

    /**
     * Verify an ES256 (ECDSA P-256 + SHA-256) signature.
     *
     * The COSE key map must contain:
     *   '1'  → 2    (kty: EC2)
     *   '3'  → -7   (alg: ES256)
     *   '-1' → 1    (crv: P-256)
     *   '-2' → <32-byte binary string>  (x coordinate)
     *   '-3' → <32-byte binary string>  (y coordinate)
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @param  array  $cose_key         Decoded COSE key map (string-keyed).
     * @param  string $verification_data Concatenated authData + SHA-256(clientDataJSON).
     * @param  string $signature         Raw DER-encoded ECDSA signature bytes.
     * @return bool                      True if signature is valid.
     * @throws \Exception                On invalid key data or OpenSSL error.
     */
    public function verify_es256( array $cose_key, string $verification_data, string $signature ): bool {
        // Extract x and y coordinates from COSE key.
        $x = $cose_key['-2'] ?? null;
        $y = $cose_key['-3'] ?? null;

        if ( ! is_string( $x ) || 32 !== strlen( $x ) ) {
            throw new \Exception( '[Authentry] ES256: x coordinate must be a 32-byte string.' );
        }
        if ( ! is_string( $y ) || 32 !== strlen( $y ) ) {
            throw new \Exception( '[Authentry] ES256: y coordinate must be a 32-byte string.' );
        }

        $pem = $this->ec_public_key_to_pem( $x, $y );

        $result = openssl_verify( $verification_data, $signature, $pem, OPENSSL_ALGO_SHA256 );

        if ( -1 === $result ) {
            $err = openssl_error_string();
            throw new \Exception( '[Authentry] ES256 openssl_verify error: ' . $err );
        }

        return 1 === $result;
    }

    /**
     * Verify an RS256 (RSA-PKCS1-v1_5 + SHA-256) signature.
     *
     * The COSE key map must contain:
     *   '1'  → 3    (kty: RSA)
     *   '3'  → -257 (alg: RS256)
     *   '-1' → <n: modulus as big-endian binary>
     *   '-2' → <e: public exponent as big-endian binary>
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @param  array  $cose_key         Decoded COSE key map (string-keyed).
     * @param  string $verification_data Concatenated authData + SHA-256(clientDataJSON).
     * @param  string $signature         Raw RSA signature bytes.
     * @return bool                      True if signature is valid.
     * @throws \Exception                On invalid key data or OpenSSL error.
     */
    public function verify_rs256( array $cose_key, string $verification_data, string $signature ): bool {
        $n = $cose_key['-1'] ?? null;
        $e = $cose_key['-2'] ?? null;

        if ( ! is_string( $n ) || empty( $n ) ) {
            throw new \Exception( '[Authentry] RS256: modulus n must be a non-empty binary string.' );
        }
        if ( ! is_string( $e ) || empty( $e ) ) {
            throw new \Exception( '[Authentry] RS256: exponent e must be a non-empty binary string.' );
        }

        $pem = $this->rsa_public_key_to_pem( $n, $e );

        $result = openssl_verify( $verification_data, $signature, $pem, OPENSSL_ALGO_SHA256 );

        if ( -1 === $result ) {
            $err = openssl_error_string();
            throw new \Exception( '[Authentry] RS256 openssl_verify error: ' . $err );
        }

        return 1 === $result;
    }

    // -------------------------------------------------------------------------
    // Key → PEM conversion
    // -------------------------------------------------------------------------

    /**
     * Convert raw EC P-256 x,y coordinates to a PEM SubjectPublicKeyInfo.
     *
     * DER structure:
     *   SEQUENCE {
     *     SEQUENCE {
     *       OID 1.2.840.10045.2.1   (ecPublicKey)
     *       OID 1.2.840.10045.3.1.7 (prime256v1 / P-256)
     *     }
     *     BIT STRING { 0x04 || x || y }
     *   }
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @param  string $x Raw 32-byte x coordinate.
     * @param  string $y Raw 32-byte y coordinate.
     * @return string    PEM-encoded public key.
     */
    private function ec_public_key_to_pem( string $x, string $y ): string {
        // OID 1.2.840.10045.2.1  (id-ecPublicKey)
        $oid_ec_public_key = $this->der_oid( [ 1, 2, 840, 10045, 2, 1 ] );
        // OID 1.2.840.10045.3.1.7  (secp256r1 / prime256v1 / P-256)
        $oid_p256 = $this->der_oid( [ 1, 2, 840, 10045, 3, 1, 7 ] );

        // Algorithm identifier: SEQUENCE { oid_ec_public_key, oid_p256 }
        $algorithm_identifier = $this->der_sequence( $oid_ec_public_key . $oid_p256 );

        // Uncompressed EC point: 0x04 || x || y
        $ec_point = "\x04" . $x . $y;

        // Wrap point in BIT STRING (prepend 0x00 for zero unused bits).
        $bit_string = $this->der_bit_string( $ec_point );

        // SubjectPublicKeyInfo: SEQUENCE { algorithmIdentifier, bitString }
        $spki = $this->der_sequence( $algorithm_identifier . $bit_string );

        return $this->der_to_pem( $spki, 'PUBLIC KEY' );
    }

    /**
     * Convert raw RSA modulus (n) and exponent (e) to a PEM SubjectPublicKeyInfo.
     *
     * DER structure:
     *   SEQUENCE {
     *     SEQUENCE {
     *       OID 1.2.840.113549.1.1.1  (rsaEncryption)
     *       NULL
     *     }
     *     BIT STRING {
     *       SEQUENCE {
     *         INTEGER n
     *         INTEGER e
     *       }
     *     }
     *   }
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @param  string $n Raw big-endian modulus bytes.
     * @param  string $e Raw big-endian exponent bytes.
     * @return string    PEM-encoded public key.
     */
    private function rsa_public_key_to_pem( string $n, string $e ): string {
        // OID 1.2.840.113549.1.1.1 (rsaEncryption)
        $oid_rsa = $this->der_oid( [ 1, 2, 840, 113549, 1, 1, 1 ] );

        // NULL parameter.
        $null_param = "\x05\x00";

        // Algorithm identifier.
        $algorithm_identifier = $this->der_sequence( $oid_rsa . $null_param );

        // RSAPublicKey: SEQUENCE { INTEGER n, INTEGER e }
        $rsa_public_key = $this->der_sequence(
            $this->der_integer( $n ) . $this->der_integer( $e )
        );

        // Wrap RSAPublicKey in BIT STRING.
        $bit_string = $this->der_bit_string( $rsa_public_key );

        // SubjectPublicKeyInfo.
        $spki = $this->der_sequence( $algorithm_identifier . $bit_string );

        return $this->der_to_pem( $spki, 'PUBLIC KEY' );
    }

    // -------------------------------------------------------------------------
    // DER / ASN.1 encoding helpers
    // -------------------------------------------------------------------------

    /**
     * Encode a DER length field (indefinite lengths are not used here).
     *
     * Short form: 1 byte for lengths 0–127.
     * Long form:  0x80 | number_of_length_bytes, then the length bytes (big-endian).
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @param  int    $length The length to encode.
     * @return string         DER-encoded length field.
     */
    private function der_length( int $length ): string {
        if ( $length < 0 ) {
            throw new \InvalidArgumentException( '[Authentry] DER length must be non-negative.' );
        }

        if ( $length <= 127 ) {
            return chr( $length );
        }

        // Determine how many bytes are needed for the length value.
        $len_bytes = '';
        $tmp       = $length;
        while ( $tmp > 0 ) {
            $len_bytes = chr( $tmp & 0xFF ) . $len_bytes;
            $tmp >>= 8;
        }

        return chr( 0x80 | strlen( $len_bytes ) ) . $len_bytes;
    }

    /**
     * Wrap content in a DER SEQUENCE (tag 0x30).
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @param  string $contents DER-encoded contents.
     * @return string           DER SEQUENCE TLV.
     */
    private function der_sequence( string $contents ): string {
        return "\x30" . $this->der_length( strlen( $contents ) ) . $contents;
    }

    /**
     * Wrap content in a DER BIT STRING (tag 0x03).
     *
     * Prepends a 0x00 byte indicating zero unused bits.
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @param  string $contents Raw bit string value (no leading unused-bits byte).
     * @return string           DER BIT STRING TLV.
     */
    private function der_bit_string( string $contents ): string {
        $value = "\x00" . $contents; // 0x00 = zero unused bits.
        return "\x03" . $this->der_length( strlen( $value ) ) . $value;
    }

    /**
     * Encode an OID arc list as a DER OID (tag 0x06).
     *
     * Per X.690:
     *   - First two arcs combined: first_arc * 40 + second_arc.
     *   - Each subsequent arc: base-128 big-endian with high bit set on all
     *     but the last byte.
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @param  array $arcs Integer array of OID arc components (e.g., [1,2,840,10045,2,1]).
     * @return string      DER OID TLV.
     * @throws \Exception  If fewer than two arcs are provided.
     */
    private function der_oid( array $arcs ): string {
        if ( count( $arcs ) < 2 ) {
            throw new \Exception( '[Authentry] OID must have at least 2 arcs.' );
        }

        // Encode the first two arcs.
        $oid_bytes = $this->oid_base128( $arcs[0] * 40 + $arcs[1] );

        // Encode each remaining arc.
        for ( $i = 2, $n = count( $arcs ); $i < $n; $i++ ) {
            $oid_bytes .= $this->oid_base128( $arcs[ $i ] );
        }

        return "\x06" . $this->der_length( strlen( $oid_bytes ) ) . $oid_bytes;
    }

    /**
     * Encode a non-negative integer in base-128 (OID sub-identifier encoding).
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @param  int    $value Non-negative integer value.
     * @return string        Base-128 encoded bytes.
     */
    private function oid_base128( int $value ): string {
        if ( 0 === $value ) {
            return "\x00";
        }

        $bytes = '';
        $first = true;
        while ( $value > 0 ) {
            $byte  = $value & 0x7F;
            $value >>= 7;
            if ( ! $first ) {
                $byte |= 0x80; // Set high bit on all but the last byte.
            }
            $bytes = chr( $byte ) . $bytes;
            $first = false;
        }

        return $bytes;
    }

    /**
     * Encode a big-endian unsigned integer as a DER INTEGER (tag 0x02).
     *
     * Per X.690: if the high bit of the first byte is set, prepend 0x00 to
     * indicate a positive integer (since DER INTEGER is two's complement).
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @param  string $bytes Raw big-endian unsigned integer bytes.
     * @return string        DER INTEGER TLV.
     */
    private function der_integer( string $bytes ): string {
        // Remove leading zero bytes (but keep at least one byte).
        $bytes = ltrim( $bytes, "\x00" );
        if ( '' === $bytes ) {
            $bytes = "\x00";
        }

        // Prepend 0x00 if the high bit is set (to ensure positive interpretation).
        if ( ord( $bytes[0] ) & 0x80 ) {
            $bytes = "\x00" . $bytes;
        }

        return "\x02" . $this->der_length( strlen( $bytes ) ) . $bytes;
    }

    /**
     * Convert raw DER bytes to PEM format with the given label.
     *
     * @since  1.0.0
     * @author Hossein <hi@hossein.uk>
     *
     * @param  string $der   Raw DER-encoded data.
     * @param  string $label PEM label without dashes (e.g., 'PUBLIC KEY').
     * @return string        PEM-encoded string.
     */
    private function der_to_pem( string $der, string $label ): string {
        $b64 = base64_encode( $der );
        $b64_wrapped = wordwrap( $b64, 64, "\n", true );
        return "-----BEGIN {$label}-----\n{$b64_wrapped}\n-----END {$label}-----\n";
    }
}