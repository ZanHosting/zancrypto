<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509\_enum;

/**
 * X.509 key usage bits (RFC 5280 §4.2.1.3), mapped to their bit index in the extension.
 *
 * Cases can be added in any version, so a `match` over them needs a
 * `default`.
 */
enum X509KeyUsage: int
{
    case DIGITAL_SIGNATURE = 0;
    case NON_REPUDIATION = 1;
    case KEY_ENCIPHERMENT = 2;
    case DATA_ENCIPHERMENT = 3;
    case KEY_AGREEMENT = 4;
    case CERTIFICATE_SIGNING = 5;
    case CRL_SIGNING = 6;
}
