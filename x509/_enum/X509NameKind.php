<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509\_enum;

/** The kinds of name a certificate's alternative names or an authority's permitted names hold, each by its GeneralName tag (RFC 5280 §4.2.1.6). */
enum X509NameKind: int
{
    case EMAIL = 1;
    case DNS = 2;
    case URI = 6;
    case IP = 7;

    /** The kind as a name's written form starts, as OpenSSL writes it: DNS, IP, URI, Email. */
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
