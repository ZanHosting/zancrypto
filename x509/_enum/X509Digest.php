<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509\_enum;

use const OPENSSL_ALGO_SHA256;
use const OPENSSL_ALGO_SHA384;
use const OPENSSL_ALGO_SHA512;

/**
 * The hash a signature is made over. An ML-DSA signature has no separate
 * hash to choose: X.509 uses pure ML-DSA, which takes the whole signed
 * message and hashes it inside the algorithm (RFC 9881 §3), so a
 * certificate an ML-DSA key signs is recorded with PURE.
 */
enum X509Digest: int
{
    case SHA256 = 1;
    case SHA384 = 2;
    case SHA512 = 3;
    case PURE = 4;

    /**
     * What `openssl_sign` and `openssl_verify` take for it. For PURE that
     * is 0, which hands OpenSSL no digest, so it signs the message itself
     * with an empty context, as pure ML-DSA in X.509 requires.
     */
    public function opensslAlgorithm(): int
    {
        return match ($this) {
            self::SHA256 => OPENSSL_ALGO_SHA256,
            self::SHA384 => OPENSSL_ALGO_SHA384,
            self::SHA512 => OPENSSL_ALGO_SHA512,
            self::PURE => 0,
        };
    }
}
