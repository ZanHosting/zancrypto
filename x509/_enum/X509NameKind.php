<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509\_enum;

/**
 * Supported GeneralName kinds for SANs and Name Constraints, mapped to their RFC 5280 §4.2.1.6 tag numbers.
 *
 * Cases can be added in any version, so a `match` over them needs a
 * `default`.
 */
enum X509NameKind: int
{
    case EMAIL = 1;
    case DNS = 2;
    case URI = 6;
    case IP = 7;

    /** Returns the OpenSSL-style prefix (`Email`, `DNS`, `URI`, or `IP`). */
    public function prefix(): string
    {
        return match ($this) {
            self::EMAIL => 'Email',
            self::DNS => 'DNS',
            self::URI => 'URI',
            self::IP => 'IP',
        };
    }
}
