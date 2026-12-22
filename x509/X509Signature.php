<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

use OpenSSLAsymmetricKey;
use RuntimeException;
use ZanHosting\ZanCrypto\_enum\Asn1Type;
use ZanHosting\ZanCrypto\Asn1Element;
use ZanHosting\ZanCrypto\x509\_enum\X509Digest;
use ZanHosting\ZanCrypto\x509\_enum\X509Oid;
use function count;
use function openssl_sign;
use function openssl_verify;

/**
 * Signing what X.509 signs (a certificate's, a signing request's or a
 * revocation list's to-be-signed part), and checking such a signature:
 * RSA's PKCS #1 v1.5 or ECDSA, over SHA-256, -384 or -512, or pure
 * ML-DSA (RFC 9881). An algorithm of any other kind (RSASSA-PSS, SHA-1,
 * Ed25519, SLH-DSA, HashML-DSA) is not supported, and never checks.
 */
final class X509Signature
{
    private function __construct() {}

    public static function sign(
        string $signed,
        OpenSSLAsymmetricKey $privateKey,
        X509Digest $digest,
    ): string {
        $signature = '';
        if (!openssl_sign(
            data: $signed,
            signature: $signature,
            private_key: $privateKey,
            algorithm: $digest->opensslAlgorithm(),
        )) {
            throw new RuntimeException(message: 'OpenSSL could not sign.');
        }
        return $signature;
    }

    /**
     * Whether `$signature` over `$signed` is `$key`'s, by the algorithm the
     * AlgorithmIdentifier `$algorithm` names, which must suit the key: an
     * RSA one for an RSA key, an ECDSA one for an EC key, and for an
     * ML-DSA key the identifier of that key's own level.
     */
    public static function verify(
        string $signed,
        string $signature,
        Asn1Element $algorithm,
        X509PublicKey $key,
    ): bool {
        $digest = self::digestOf(algorithm: $algorithm);
        $oid = ($algorithm->children() ?? [])[0] ?? null;
        $oid = $oid?->objectIdentifier();
        $suitsKey =
            $digest !== null
            && $key->type !== null
            && (
                $key->type->isMlDsa()
                    ? $key->type->mlDsaOid()?->value === $oid
                    : $digest !== X509Digest::PURE
                    && $key->type->isRsa() === self::isRsa(algorithm: $algorithm)
            );
        if (!$suitsKey) {
            return false;
        }
        return (
            openssl_verify(
                data: $signed,
                signature: $signature,
                public_key: $key->opensslKey,
                algorithm: $digest->opensslAlgorithm(),
            ) === 1
        );
    }

    /**
     * The digest of a supported signature algorithm, PURE for ML-DSA's;
     * null for any other, or one written with parameters it does not take:
     * RSA's carry a NULL parameter or none, ECDSA's and ML-DSA's none (RFC
     * 4055 §5, RFC 5758 §3.2, RFC 9881 §2).
     */
    public static function digestOf(Asn1Element $algorithm): ?X509Digest
    {
        $parts = $algorithm->is(type: Asn1Type::SEQUENCE)
            ? $algorithm->children()
            : null;
        $count = $parts === null ? 0 : count(value: $parts);
        $oid = $count === 0 ? null : $parts[0]->objectIdentifier();
        $rsaDigest = match ($oid) {
            X509Oid::SHA256_WITH_RSA->value => X509Digest::SHA256,
            X509Oid::SHA384_WITH_RSA->value => X509Digest::SHA384,
            X509Oid::SHA512_WITH_RSA->value => X509Digest::SHA512,
            default => null,
        };
        $ecdsaDigest = match ($oid) {
            X509Oid::ECDSA_WITH_SHA256->value => X509Digest::SHA256,
            X509Oid::ECDSA_WITH_SHA384->value => X509Digest::SHA384,
            X509Oid::ECDSA_WITH_SHA512->value => X509Digest::SHA512,
            default => null,
        };
        $mlDsa = match ($oid) {
            X509Oid::ML_DSA_44->value, X509Oid::ML_DSA_65->value, X509Oid::ML_DSA_87->value => X509Digest::PURE,
            default => null,
        };
        $rsaShaped = $count === 1 || ($count === 2 && $parts[1]->isNull());
        return match (true) {
            $rsaDigest !== null => $rsaShaped ? $rsaDigest : null,
            $ecdsaDigest !== null => $count === 1 ? $ecdsaDigest : null,
            $mlDsa !== null => $count === 1 ? $mlDsa : null,
            default => null,
        };
    }

    private static function isRsa(Asn1Element $algorithm): bool
    {
        $oid = ($algorithm->children() ?? [])[0] ?? null;
        return match ($oid?->objectIdentifier()) {
            X509Oid::SHA256_WITH_RSA->value, X509Oid::SHA384_WITH_RSA->value, X509Oid::SHA512_WITH_RSA->value => true,
            default => false,
        };
    }
}
