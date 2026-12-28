<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509\_enum;

use const OPENSSL_ALGO_SHA256;
use const OPENSSL_ALGO_SHA384;
use const OPENSSL_ALGO_SHA512;

/**
 * Digest algorithm used for an X.509 signature. ML-DSA uses pure ML-DSA
 * (hashing the full message internally per RFC 9881 §3) and has no separate
 * hash choice, so ML-DSA signatures use `PURE`.
 *
 * Cases can be added in any version, so a `match` over them needs a
 * `default`.
 */
enum X509Digest: int
{
    case SHA256 = 1;
    case SHA384 = 2;
    case SHA512 = 3;
    case PURE = 4;

    /**
     * Algorithm constant passed to `openssl_sign` and `openssl_verify`. For
     * `PURE` this is `0`, passing no separate digest so OpenSSL signs the
     * raw message with an empty context as pure ML-DSA requires.
     *
     * @internal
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
