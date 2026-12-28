<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\_enum;

use InvalidArgumentException;
use ZanHosting\ZanCrypto\x509\_enum\X509Digest;
use ZanHosting\ZanCrypto\x509\_enum\X509KeyType;
use ZanHosting\ZanCrypto\x509\_enum\X509Oid;
use ZanHosting\ZanUtils\_enum\EnumHelpers;
use function array_find;
use const OPENSSL_ALGO_SHA256;
use const OPENSSL_ALGO_SHA384;

/**
 * Signature algorithm identifiers as named by JOSE and COSE. The ML-DSA cases
 * represent pure ML-DSA with an empty context (FIPS 204 Algorithm 2), defined
 * for JOSE and COSE in RFC 9964 with key type `"AKP"`.
 *
 * Stored as integer values. Rows holding ML-DSA or ES384 values cannot be
 * read by older code, so gate issuing or accepting them until all readers
 * support those cases.
 *
 * Cases can be added in any version, so a `match` over them needs a
 * `default`.
 */
enum Algo: int
{
    use EnumHelpers;

    case EdDSA = 10;
    case ES256 = 20;
    /** ECDSA on P-384 with SHA-384 (RFC 7518 §3.4). */
    case ES384 = 21;
    case RS256 = 30;
    case ML_DSA_44 = 44;
    case ML_DSA_65 = 65;
    case ML_DSA_87 = 87;

    /** Case-sensitive JOSE algorithm name used in a token's and key's `alg` header (RFC 7515 §4.1.1). */
    public function joseName(): string
    {
        return match ($this) {
            self::EdDSA => 'EdDSA',
            self::ES256 => 'ES256',
            self::ES384 => 'ES384',
            self::RS256 => 'RS256',
            self::ML_DSA_44 => 'ML-DSA-44',
            self::ML_DSA_65 => 'ML-DSA-65',
            self::ML_DSA_87 => 'ML-DSA-87',
        };
    }

    /** Returns the case matching JOSE name `$name`, or null if unknown. */
    public static function tryFromJoseName(mixed $name): ?self
    {
        return array_find(
            array: self::cases(),
            callback: static fn(self $algo): bool => (
                $algo->joseName()
                === $name
            ),
        );
    }

    public function isMlDsa(): bool
    {
        return match ($this) {
            self::ML_DSA_44, self::ML_DSA_65, self::ML_DSA_87 => true,
            self::EdDSA, self::ES256, self::ES384, self::RS256 => false,
        };
    }

    public function coseAlgId(): int
    {
        return match ($this) {
            self::EdDSA => -8,
            self::ES256 => -7,
            self::ES384 => -35,
            self::RS256 => -257,
            self::ML_DSA_44 => -48,
            self::ML_DSA_65 => -49,
            self::ML_DSA_87 => -50,
        };
    }

    public function jwkKeyType(): string
    {
        return match ($this) {
            self::EdDSA => 'OKP',
            self::ES256, self::ES384 => 'EC',
            self::RS256 => 'RSA',
            self::ML_DSA_44, self::ML_DSA_65, self::ML_DSA_87 => 'AKP',
        };
    }

    public function jwkCurve(): string
    {
        return match ($this) {
            self::EdDSA => 'Ed25519',
            self::ES256 => 'P-256',
            self::ES384 => 'P-384',
            default => throw new InvalidArgumentException(
                'Not available for ' . $this->name,
            ),
        };
    }

    /**
     * Byte length of one ECDSA coordinate and of each half (`r` or `s`) of
     * its JOSE signature (RFC 7518 §3.4), or null for non-ECDSA algorithms.
     *
     * @internal
     */
    public function ecCoordinateLength(): ?int
    {
        return match ($this) {
            self::ES256 => 32,
            self::ES384 => 48,
            self::EdDSA, self::RS256, self::ML_DSA_44, self::ML_DSA_65, self::ML_DSA_87 => null,
        };
    }

    /** Byte length of a JOSE ECDSA signature (`r || s`, each at the curve's coordinate length). */
    public function joseEcdsaSignatureLength(): int
    {
        return match ($this) {
            self::ES256 => 64,
            self::ES384 => 96,
            default => throw new InvalidArgumentException(
                'Not available for ' . $this->name,
            ),
        };
    }

    /**
     * Digest constant passed to `openssl_sign` and `openssl_verify`: SHA-256
     * for ES256/RS256, SHA-384 for ES384, and 0 (no digest) for ML-DSA so
     * OpenSSL signs the message directly with an empty context.
     */
    public function opensslDigest(): int
    {
        return match ($this) {
            self::ES256, self::RS256 => OPENSSL_ALGO_SHA256,
            self::ES384 => OPENSSL_ALGO_SHA384,
            self::ML_DSA_44, self::ML_DSA_65, self::ML_DSA_87 => X509Digest::PURE->opensslAlgorithm(),
            default => throw new InvalidArgumentException(
                'Not available for ' . $this->name,
            ),
        };
    }

    /**
     * Corresponding X.509 key type for ML-DSA algorithms, or null for others.
     *
     * @internal
     */
    public function mlDsaKeyType(): ?X509KeyType
    {
        return match ($this) {
            self::ML_DSA_44 => X509KeyType::ML_DSA_44,
            self::ML_DSA_65 => X509KeyType::ML_DSA_65,
            self::ML_DSA_87 => X509KeyType::ML_DSA_87,
            self::EdDSA, self::ES256, self::ES384, self::RS256 => null,
        };
    }

    /** Returns the ML-DSA algorithm matching an X.509 key type, or null for other types. */
    public static function forMlDsaKeyType(?X509KeyType $type): ?self
    {
        return match ($type) {
            X509KeyType::ML_DSA_44 => self::ML_DSA_44,
            X509KeyType::ML_DSA_65 => self::ML_DSA_65,
            X509KeyType::ML_DSA_87 => self::ML_DSA_87,
            default => null,
        };
    }

    /**
     * Public key byte length for an ML-DSA algorithm (FIPS 204 Table 2), or null for others.
     *
     * @internal
     */
    public function mlDsaPublicKeyLength(): ?int
    {
        return $this->mlDsaKeyType()?->mlDsaPublicKeyLength();
    }

    /**
     * OID identifying an ML-DSA algorithm's keys and signatures (RFC 9881), or null for others.
     *
     * @internal
     */
    public function mlDsaOid(): ?X509Oid
    {
        return $this->mlDsaKeyType()?->mlDsaOid();
    }
}
