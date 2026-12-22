<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto;

use ZanHosting\ZanCrypto\_enum\Algo;
use function strlen;

/**
 * A public key as X.509 SubjectPublicKeyInfo DER (RFC 5280 §4.1.2.7),
 * the form a PEM PUBLIC KEY block holds, built from the numbers a JWK or
 * a COSE key gives.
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

    /** A P-256 key from its uncompressed point (0x04, X, Y); null when it is not one. */
    public static function p256(string $ecPoint): ?string
    {
        return self::ecKey(
            ecPoint: $ecPoint,
            coordinateLength: 32,
            curveOid: self::P256_CURVE_OID,
        );
    }

    /** A P-384 key from its uncompressed point (0x04, X, Y); null when it is not one. */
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
     * An ML-DSA key from its raw public key, as a JWK's `pub` or a COSE
     * key's -1 gives it: the identifier of its level with no parameters
     * (RFC 9881 §4); null when the key is not that level's length.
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

    /** An RSA key from its PKCS#1 RSAPublicKey DER (RFC 8017 §A.1.1). */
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
     * An RSA key's PKCS#1 RSAPublicKey DER from its modulus and exponent,
     * each unsigned big-endian bytes.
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
