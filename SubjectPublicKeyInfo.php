<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto;

use ZanHosting\ZanCrypto\_enum\Algo;
use function strlen;

/**
 * Builds X.509 SubjectPublicKeyInfo DER (RFC 5280 §4.1.2.7)—the format inside
 * a PEM PUBLIC KEY block—from raw JWK or COSE key material.
 */
final class SubjectPublicKeyInfo
{
    /** id-ecPublicKey. */
    private const string EC_PUBLIC_KEY_OID = '1.2.840.10045.2.1';

    /** prime256v1 (P-256). */
    private const string P256_CURVE_OID = '1.2.840.10045.3.1.7';

    /** secp384r1 (P-384). */
    private const string P384_CURVE_OID = '1.3.132.0.34';

    /** rsaEncryption. */
    private const string RSA_ENCRYPTION_OID = '1.2.840.113549.1.1.1';

    /** Encodes an uncompressed P-256 point (`0x04 || X || Y`), or returns null if invalid. */
    public static function p256(string $ecPoint): ?string
    {
        return self::ecKey(
            ecPoint: $ecPoint,
            coordinateLength: 32,
            curveOid: self::P256_CURVE_OID,
        );
    }

    /** Encodes an uncompressed P-384 point (`0x04 || X || Y`), or returns null if invalid. */
    public static function p384(string $ecPoint): ?string
    {
        return self::ecKey(
            ecPoint: $ecPoint,
            coordinateLength: 48,
            curveOid: self::P384_CURVE_OID,
        );
    }

    private static function ecKey(
        string $ecPoint,
        int $coordinateLength,
        string $curveOid,
    ): ?string {
        if (
            strlen($ecPoint) !== 1 + (2 * $coordinateLength)
            || $ecPoint[0] !== "\x04"
        ) {
            return null;
        }
        return Asn1::sequence(
            Asn1::sequence(
                Asn1::objectIdentifier(dotted: self::EC_PUBLIC_KEY_OID),
                Asn1::objectIdentifier(dotted: $curveOid),
            ),
            Asn1::bitString(bytes: $ecPoint),
        );
    }

    /**
     * Encodes a raw ML-DSA public key (as found in a JWK `pub` field or COSE
     * parameter -1) using the OID for its level with no parameters
     * (RFC 9881 §4). Returns null if the byte length does not match.
     */
    public static function mlDsa(Algo $algo, string $publicKey): ?string
    {
        $oid = $algo->mlDsaOid();
        if (
            $oid === null
            || strlen($publicKey) !== $algo->mlDsaPublicKeyLength()
        ) {
            return null;
        }
        return Asn1::sequence(
            Asn1::sequence(Asn1::objectIdentifier(dotted: $oid->value)),
            Asn1::bitString(bytes: $publicKey),
        );
    }

    /** Wraps PKCS#1 RSAPublicKey DER (RFC 8017 §A.1.1) in a SubjectPublicKeyInfo. */
    public static function rsa(string $rsaPublicKey): string
    {
        return Asn1::sequence(
            Asn1::sequence(
                Asn1::objectIdentifier(dotted: self::RSA_ENCRYPTION_OID),
                Asn1::null(),
            ),
            Asn1::bitString(bytes: $rsaPublicKey),
        );
    }

    /**
     * Builds PKCS#1 RSAPublicKey DER from unsigned big-endian modulus and
     * exponent bytes.
     */
    public static function rsaPublicKey(
        string $modulus,
        string $exponent,
    ): string {
        return Asn1::sequence(
            Asn1::integer(unsignedBytes: $modulus),
            Asn1::integer(unsignedBytes: $exponent),
        );
    }
}
