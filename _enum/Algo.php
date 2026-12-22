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
 * A signature algorithm as JOSE and COSE name it. The ML-DSA cases are
 * pure ML-DSA with an empty context (FIPS 204 Algorithm 2), as RFC 9964
 * defines them for JOSE and COSE; their keys are of type "AKP".
 *
 * Stored as its integer value. A row holding an ML-DSA or ES384 case cannot
 * be read by code older than those cases, so callers should gate issuing or
 * accepting them until every reader supports them.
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

    /** The name JOSE gives it, in a token's `alg` and a key's `alg` (case-sensitive, RFC 7515 §4.1.1). */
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

    /** The case JOSE names `$name`; null for any other name. */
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

    public function jwtKeyType(): string
    {
        return match ($this) {
            self::EdDSA => 'OKP',
            self::ES256, self::ES384 => 'EC',
            self::RS256 => 'RSA',
            self::ML_DSA_44, self::ML_DSA_65, self::ML_DSA_87 => 'AKP',
        };
    }

    public function jwtCurve(): string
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
     * The length in bytes of one coordinate of an ECDSA key's point, and
     * of each half of its JOSE signature (RFC 7518 §3.4); null for the
     * others.
     */
    public function ecCoordinateLength(): ?int
    {
        return match ($this) {
            self::ES256 => 32,
            self::ES384 => 48,
            self::EdDSA, self::RS256, self::ML_DSA_44, self::ML_DSA_65, self::ML_DSA_87 => null,
        };
    }

    /** The length in bytes of an ECDSA signature as JOSE holds it, R and S each at the curve's coordinate length. */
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
     * What `openssl_sign` and `openssl_verify` take for it: SHA-256 for
     * ES256 and RS256, SHA-384 for ES384, and for ML-DSA no digest (0),
     * so OpenSSL signs the message itself with an empty context.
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

    /** The X.509 key type of an ML-DSA algorithm, which makes and reads its keys; null for the others. */
    public function mlDsaKeyType(): ?X509KeyType
    {
        return match ($this) {
            self::ML_DSA_44 => X509KeyType::ML_DSA_44,
            self::ML_DSA_65 => X509KeyType::ML_DSA_65,
            self::ML_DSA_87 => X509KeyType::ML_DSA_87,
            self::EdDSA, self::ES256, self::ES384, self::RS256 => null,
        };
    }

    /** The ML-DSA algorithm of an X.509 key type; null for a key of any other type. */
    public static function forMlDsaKeyType(?X509KeyType $type): ?self
    {
        return match ($type) {
            X509KeyType::ML_DSA_44 => self::ML_DSA_44,
            X509KeyType::ML_DSA_65 => self::ML_DSA_65,
            X509KeyType::ML_DSA_87 => self::ML_DSA_87,
            default => null,
        };
    }

    /** The public key's length in bytes for an ML-DSA algorithm (FIPS 204 Table 2); null for the others. */
    public function mlDsaPublicKeyLength(): ?int
    {
        return $this->mlDsaKeyType()?->mlDsaPublicKeyLength();
    }

    /** The object identifier of an ML-DSA algorithm's keys and signatures (RFC 9881); null for the others. */
    public function mlDsaOid(): ?X509Oid
    {
        return $this->mlDsaKeyType()?->mlDsaOid();
    }
}
