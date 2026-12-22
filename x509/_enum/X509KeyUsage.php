<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509\_enum;

/** What a certificate's key may be used for (RFC 5280 §4.2.1.3), each by its bit in the key usage extension. */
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
