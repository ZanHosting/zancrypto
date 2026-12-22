<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509\_enum;

/**
 * Why a certificate was revoked, as a CRL says it (RFC 5280 §5.3.1's
 * CRLReason). A hold, which can be taken back, is left out: a revocation
 * here is final.
 */
enum X509RevocationReason: int
{
    case UNSPECIFIED = 0;
    case KEY_COMPROMISE = 1;
    case AUTHORITY_COMPROMISE = 2;
    case AFFILIATION_CHANGED = 3;
    case SUPERSEDED = 4;
    case CESSATION_OF_OPERATION = 5;
    case PRIVILEGE_WITHDRAWN = 9;

    /**
     * The reasons a certificate that is no authority is revoked for, as the
     * CA/Browser Forum's baseline requirements allow: an authority's
     * compromise is an authority's.
     *
     * @return list<self>
     */
    public static function forCertificates(): array
    {
        return [
            self::UNSPECIFIED,
            self::KEY_COMPROMISE,
            self::AFFILIATION_CHANGED,
            self::SUPERSEDED,
            self::CESSATION_OF_OPERATION,
            self::PRIVILEGE_WITHDRAWN,
        ];
    }

    /**
     * The reasons an authority is revoked for, as the CA/Browser Forum's
     * baseline requirements allow: a privilege withdrawn is a
     * certificate's.
     *
     * @return list<self>
     */
    public static function forAuthorities(): array
    {
        return [
            self::UNSPECIFIED,
            self::KEY_COMPROMISE,
            self::AUTHORITY_COMPROMISE,
            self::AFFILIATION_CHANGED,
            self::SUPERSEDED,
            self::CESSATION_OF_OPERATION,
        ];
    }
}
