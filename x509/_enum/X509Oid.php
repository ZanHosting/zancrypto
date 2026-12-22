<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509\_enum;

/** The object identifiers zancrypto's X.509 writes and recognizes, by their dotted form. */
enum X509Oid: string
{
    // Name attributes (X.520), and PKCS #9's email address.
    case COMMON_NAME = '2.5.4.3';
    case COUNTRY = '2.5.4.6';
    case CITY = '2.5.4.7';
    case STATE = '2.5.4.8';
    case ORGANIZATION = '2.5.4.10';
    case UNIT = '2.5.4.11';
    case EMAIL = '1.2.840.113549.1.9.1';
    /** A signing request's attribute holding the extensions it asks for (PKCS #9). */
    case EXTENSION_REQUEST = '1.2.840.113549.1.9.14';

    // Keys.
    case RSA_ENCRYPTION = '1.2.840.113549.1.1.1';
    case EC_PUBLIC_KEY = '1.2.840.10045.2.1';
    case CURVE_P256 = '1.2.840.10045.3.1.7';
    case CURVE_P384 = '1.3.132.0.34';
    case CURVE_P521 = '1.3.132.0.35';
    // ML-DSA (FIPS 204) names both the key and its signature by one
    // identifier, with no parameters (RFC 9881).
    case ML_DSA_44 = '2.16.840.1.101.3.4.3.17';
    case ML_DSA_65 = '2.16.840.1.101.3.4.3.18';
    case ML_DSA_87 = '2.16.840.1.101.3.4.3.19';

    // Signatures.
    case SHA256_WITH_RSA = '1.2.840.113549.1.1.11';
    case SHA384_WITH_RSA = '1.2.840.113549.1.1.12';
    case SHA512_WITH_RSA = '1.2.840.113549.1.1.13';
    case ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';
    case ECDSA_WITH_SHA384 = '1.2.840.10045.4.3.3';
    case ECDSA_WITH_SHA512 = '1.2.840.10045.4.3.4';

    // Extensions (RFC 5280).
    case SUBJECT_KEY_IDENTIFIER = '2.5.29.14';
    case KEY_USAGE = '2.5.29.15';
    case ALTERNATIVE_NAMES = '2.5.29.17';
    case BASIC_CONSTRAINTS = '2.5.29.19';
    case CRL_NUMBER = '2.5.29.20';
    case REVOCATION_REASON = '2.5.29.21';
    case NAME_CONSTRAINTS = '2.5.29.30';
    case CRL_DISTRIBUTION_POINTS = '2.5.29.31';
    case AUTHORITY_KEY_IDENTIFIER = '2.5.29.35';
    case EXTENDED_KEY_USAGE = '2.5.29.37';

    // Extended key usages.
    case SERVER_AUTHENTICATION = '1.3.6.1.5.5.7.3.1';
    case CLIENT_AUTHENTICATION = '1.3.6.1.5.5.7.3.2';
    /** Any purpose at all (RFC 5280 §4.2.1.12). */
    case ANY_KEY_PURPOSE = '2.5.29.37.0';
}
