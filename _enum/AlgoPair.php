<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\_enum;

use function array_find;

/**
 * Dual-signature algorithm over a single JWS signing input, using two
 * independent keys so forging a token requires breaking both: pure ML-DSA-87
 * and Ed25519, each with an empty context (matching Algo::ML_DSA_87 and
 * Algo::EdDSA standalone).
 *
 * Because this pair is not a registered JOSE algorithm, it uses a
 * collision-resistant name under our own domain (RFC 7515 §4.1.1). The IETF's
 * composite draft (`draft-ietf-jose-pq-composite-sigs`, ML-DSA-87-ES384)
 * pairs ML-DSA-87 with ECDSA P-384 and signs with a context string that PHP's
 * `openssl_verify()` cannot pass. Bytes follow the composite layout of
 * RFC 10073: ML-DSA-87 signature followed by Ed25519 signature; the AKP key
 * (RFC 9964) stores the ML-DSA-87 public key followed by the Ed25519 public
 * key. Both components have fixed lengths, so splitting is positional.
 *
 * Both signatures cover the header naming this pair, so neither half verifies
 * as a standalone token. Never stored in the database.
 *
 * Cases can be added in any version, so a `match` over them needs a
 * `default`.
 */
enum AlgoPair
{
    case ML_DSA_87_ED25519;

    /** Returns the algorithm name used in a token's and key's `alg` header. */
    public function joseName(): string
    {
        return match ($this) { self::ML_DSA_87_ED25519 => 'https://zanhosting.com/jose/ML-DSA-87+Ed25519' };
    }

    /** Returns the case matching JOSE name `$name`, or null if unknown. */
    public static function tryFromJoseName(mixed $name): ?self
    {
        return array_find(
            array: self::cases(),
            callback: static fn(self $pair): bool => (
                $pair->joseName()
                === $name
            ),
        );
    }

    /** Returns the algorithm of the first signature and public key. */
    public function first(): Algo
    {
        return match ($this) { self::ML_DSA_87_ED25519 => Algo::ML_DSA_87 };
    }

    /** Returns the algorithm of the second signature and public key. */
    public function second(): Algo
    {
        return match ($this) { self::ML_DSA_87_ED25519 => Algo::EdDSA };
    }

    /** Returns the first signature's byte length (FIPS 204 Table 2). */
    public function firstSignatureLength(): int
    {
        return match ($this) { self::ML_DSA_87_ED25519 => 4627 };
    }

    /** Returns the second signature's byte length (RFC 8032). */
    public function secondSignatureLength(): int
    {
        return match ($this) { self::ML_DSA_87_ED25519 => 64 };
    }

    /** Returns the first public key's byte length (FIPS 204 Table 2). */
    public function firstPublicKeyLength(): int
    {
        return match ($this) { self::ML_DSA_87_ED25519 => 2592 };
    }

    /** Returns the second public key's byte length (RFC 8032). */
    public function secondPublicKeyLength(): int
    {
        return match ($this) { self::ML_DSA_87_ED25519 => 32 };
    }

    /** Returns the JWK `kty` value used for this pair's keys (RFC 9964). */
    public function jwkKeyType(): string
    {
        return 'AKP';
    }
}
