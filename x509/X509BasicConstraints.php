<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

/**
 * Basic constraints from an X.509 certificate: whether it is a CA and its maximum subordinate path length.
 *
 * @internal
 */
final readonly class X509BasicConstraints
{
    public function __construct(
        public bool $authority,
        /** Null if unlimited or if not a CA. */ public ?int $pathLength,
    ) {}
}
