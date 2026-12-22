<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

use ZanHosting\ZanCrypto\x509\_enum\X509RevocationReason;

/** One revoked certificate a revocation list names. */
final readonly class X509RevokedCertificate
{
    public function __construct(
        /** The serial number's unsigned big-endian bytes. */
        public string $serial,
        /** Unix seconds. */ public int $revokedAt,
        public X509RevocationReason $reason,
    ) {}
}
