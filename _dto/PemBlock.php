<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\_dto;

/** Single PEM block (RFC 7468): its label (such as CERTIFICATE) and decoded DER bytes. */
final readonly class PemBlock
{
    public function __construct(
        public string $label,
        public string $der,
    ) {}
}
