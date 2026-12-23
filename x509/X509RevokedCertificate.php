<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

use ZanHosting\ZanCrypto\x509\_enum\X509RevocationReason;

/** Single revoked certificate entry inside a CRL. */
final readonly class X509RevokedCertificate
{
    public function __construct(
        /** Serial number as unsigned big-endian bytes. */
        public string $serial,
        /** Unix seconds. */ public int $revokedAt,
        public X509RevocationReason $reason,
    ) {}
}
