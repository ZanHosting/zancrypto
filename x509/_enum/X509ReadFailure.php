<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509\_enum;

/**
 * Reason a certificate failed parsing (reporting the first failed check).
 *
 * Cases can be added in any version, so a `match` over them needs a
 * `default`.
 */
enum X509ReadFailure
{
    case NOT_DER;
    case NOT_A_CERTIFICATE;
    case VERSION;
    case SERIAL;
    case ALGORITHMS_DIFFER;
    case VALIDITY;
    case NAME;
    case PUBLIC_KEY;
    case EXTENSIONS;
    case MALFORMED_EXTENSION;
    case UNREAD_NAME_KIND;
    case UNKNOWN_CRITICAL_EXTENSION;

    /** Returns the refusal clause describing this failure (suitable at the end of a sentence). */
    public function refusal(): string
    {
        return match ($this) {
            self::NOT_DER => 'is not DER: one ASN.1 element, strictly encoded, with nothing after it.',
            self::NOT_A_CERTIFICATE
                => 'is not an X.509 certificate: its parts, or those of its signed part, are not those of one.',
            self::VERSION
                => 'is of an X.509 version that is not 1, 2 or 3, or writes version 1 out, which DER leaves out.',
            self::SERIAL => 'has a serial number that is not an integer, is negative, or is longer than 20 octets.',
            self::ALGORITHMS_DIFFER => 'names a different signature algorithm inside than outside.',
            self::VALIDITY
                => 'has validity times RFC 5280 does not write: UTCTime through 2049, GeneralizedTime from 2050, to the second in UTC.',
            self::NAME => 'has an issuer or subject name that is not well formed.',
            self::PUBLIC_KEY => 'holds a public key that is not well formed, or that OpenSSL cannot load.',
            self::EXTENSIONS
                => 'has extensions that are not well formed, repeated, out of place, or in a certificate older than version 3.',
            self::MALFORMED_EXTENSION
                => 'has an extension that is not well formed: its basic constraints, key usage or purposes, names, name constraints, key identifiers or revocation list addresses.',
            self::UNREAD_NAME_KIND
                => 'holds a name of a kind not read here, such as an otherName or a directory name, among its alternative names or name constraints: only DNS names, email addresses, URIs and IP addresses are.',
            self::UNKNOWN_CRITICAL_EXTENSION
                => 'marks critical an extension that is not known here, which RFC 5280 says to refuse.',
        };
    }
}
