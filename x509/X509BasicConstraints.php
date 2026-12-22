<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

/** What a certificate's basic constraints say: whether its key is an authority's, and how many authorities may come below it. */
final readonly class X509BasicConstraints
{
    public function __construct(
        public bool $authority,
        /** Null for no limit, or for no authority. */ public ?int $pathLength,
    ) {}
}
