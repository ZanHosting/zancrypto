<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\_enum;

use function array_find;

/**
 * Two signatures over one JWS signing input, each made with its own key,
 * so that forging a token needs both algorithms broken: a pure ML-DSA-87
 * signature and an Ed25519 one, each with an empty context, as
 * Algo::ML_DSA_87 and Algo::EdDSA make them alone.
 *
 * The pair is not a registered algorithm, so its JOSE name is a
 * collision-resistant name under our own domain (RFC 7515 §4.1.1). The
 * IETF's composite of ML-DSA-87 for JOSE (draft-ietf-jose-pq-composite-sigs,
 * ML-DSA-87-ES384) pairs it with ECDSA P-384 and signs the ML-DSA part with
 * a context string, which PHP's openssl_verify() cannot pass, so PHP
 * could not check it. The bytes are laid out as RFC 10073 lays out a
 * composite: the signature is the ML-DSA-87 signature, then the Ed25519
 * one; the key, an AKP key (RFC 9964), is the ML-DSA-87 public key, then
 * the Ed25519 one. Both have fixed lengths, so each part is found by
 * position.
 *
 * The header that names the pair is part of what both signatures sign,
 * so neither half checks as a token of its own. Never stored.
 */
enum AlgoPair
{
    case ML_DSA_87_ED25519;

    /** The name in a token's `alg` and a key's `alg`. */
    public function joseName(): string
    {
        return match ($this) { self::ML_DSA_87_ED25519 => 'https://zanhosting.com/jose/ML-DSA-87+Ed25519' };
    }

    /** The case JOSE names `$name`; null for any other name. */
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

    /** The algorithm of the first signature and the first public key. */
    public function first(): Algo
    {
        return match ($this) { self::ML_DSA_87_ED25519 => Algo::ML_DSA_87 };
    }

    /** The algorithm of the second signature and the second public key. */
    public function second(): Algo
    {
        return match ($this) { self::ML_DSA_87_ED25519 => Algo::EdDSA };
    }

    /** The first signature's length in bytes (FIPS 204 Table 2). */
    public function firstSignatureLength(): int
    {
        return match ($this) { self::ML_DSA_87_ED25519 => 4627 };
    }

    /** The second signature's length in bytes (RFC 8032). */
    public function secondSignatureLength(): int
    {
        return match ($this) { self::ML_DSA_87_ED25519 => 64 };
    }

    /** The first public key's length in bytes (FIPS 204 Table 2). */
    public function firstPublicKeyLength(): int
    {
        return match ($this) { self::ML_DSA_87_ED25519 => 2592 };
    }

    /** The second public key's length in bytes (RFC 8032). */
    public function secondPublicKeyLength(): int
    {
        return match ($this) { self::ML_DSA_87_ED25519 => 32 };
    }

    /** The key type a key set lists the pair's keys under (RFC 9964). */
    public function jwtKeyType(): string
    {
        return 'AKP';
    }
}
