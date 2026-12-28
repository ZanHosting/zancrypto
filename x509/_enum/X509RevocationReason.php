<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509\_enum;

/**
 * CRL revocation reasons (RFC 5280 §5.3.1 `CRLReason`). `certificateHold` is
 * omitted because revocations here are permanent.
 *
 * Cases can be added in any version, so a `match` over them needs a
 * `default`.
 */
enum X509RevocationReason: int
{
    case UNSPECIFIED = 0;
    case KEY_COMPROMISE = 1;
    case CA_COMPROMISE = 2;
    case AFFILIATION_CHANGED = 3;
    case SUPERSEDED = 4;
    case CESSATION_OF_OPERATION = 5;
    case PRIVILEGE_WITHDRAWN = 9;

    /**
     * Revocation reasons permitted for end-entity certificates under
     * CA/Browser Forum Baseline Requirements (`CA_COMPROMISE` applies
     * only to CA certificates).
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
     * Revocation reasons permitted for CA certificates under CA/Browser Forum
     * Baseline Requirements (`PRIVILEGE_WITHDRAWN` applies only to end-entity
     * certificates).
     *
     * @return list<self>
     */
    public static function forCas(): array
    {
        return [
            self::UNSPECIFIED,
            self::KEY_COMPROMISE,
            self::CA_COMPROMISE,
            self::AFFILIATION_CHANGED,
            self::SUPERSEDED,
            self::CESSATION_OF_OPERATION,
        ];
    }
}
