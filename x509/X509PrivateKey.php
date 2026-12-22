<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

use OpenSSLAsymmetricKey;
use RuntimeException;
use ZanHosting\ZanCrypto\_enum\Asn1Type;
use ZanHosting\ZanCrypto\Asn1;
use ZanHosting\ZanCrypto\Asn1Element;
use ZanHosting\ZanCrypto\OpenSslUtils;
use ZanHosting\ZanCrypto\x509\_enum\X509Oid;
use function count;
use function in_array;
use function openssl_pkey_export;
use function sodium_memzero;
use function strlen;

/**
 * A private key as zancrypto keeps and hands it over: PKCS #8, DER.
 *
 * For ML-DSA, OpenSSL writes by default both the 32-byte seed and the
 * expanded key derived from it (RFC 9881 §6's "both" form, about 4.9 KB
 * for ML-DSA-87). The seed alone is the whole key, and it is the form Go's
 * crypto/x509 reads (Go 1.27 refuses the other two), so a key that has its
 * seed is kept in the seed form. A key imported without its seed (the
 * "expandedKey" form) cannot be brought back to one and is kept as
 * OpenSSL writes it. The parsed copies of the key are wiped where this
 * code holds them; the reader's own element objects are not, as nowhere
 * in zancrypto.
 */
final class X509PrivateKey
{
    private function __construct() {}

    public static function der(OpenSSLAsymmetricKey $privateKey): string
    {
        $pem = '';
        if (!openssl_pkey_export(key: $privateKey, output: $pem)) {
            throw new RuntimeException(
                message: 'OpenSSL could not export a private key.',
            );
        }
        $der = OpenSslUtils::pem2Der(pem: $pem);
        sodium_memzero(string: $pem);
        $seedOnly = self::mlDsaSeedOnly(pkcs8: $der);
        if ($seedOnly === null) {
            return $der;
        }
        sodium_memzero(string: $der);
        return $seedOnly;
    }

    /**
     * An ML-DSA key in the "both" form rewritten to the seed form; null
     * for any other key or form, which stays as it is.
     */
    private static function mlDsaSeedOnly(string $pkcs8): ?string
    {
        $info = Asn1Element::read(der: $pkcs8);
        $parts = $info?->is(type: Asn1Type::SEQUENCE)
            ? $info->children()
            : null;
        if ($parts === null || count(value: $parts) !== 3) {
            return null;
        }
        $algorithm = $parts[1]->is(type: Asn1Type::SEQUENCE)
            ? $parts[1]->children()
            : null;
        $oid =
            $algorithm !== null && count(value: $algorithm) === 1
                ? $algorithm[0]->objectIdentifier()
                : null;
        $mlDsa = [
            X509Oid::ML_DSA_44->value,
            X509Oid::ML_DSA_65->value,
            X509Oid::ML_DSA_87->value,
        ];
        // The identifier first, so that an RSA or EC key is not copied out.
        if (
            $oid === null
            || !in_array(needle: $oid, haystack: $mlDsa, strict: true)
        ) {
            return null;
        }
        $privateKey = $parts[2]->octets();
        $both = $privateKey === null
            ? null
            : Asn1Element::read(der: $privateKey);
        $halves = $both?->is(type: Asn1Type::SEQUENCE)
            ? $both->children()
            : null;
        $seed =
            $halves !== null && count(value: $halves) === 2
                ? $halves[0]->octets()
                : null;
        if ($privateKey !== null) {
            sodium_memzero(string: $privateKey);
        }
        if ($seed === null || strlen(string: $seed) !== 32) {
            return null;
        }
        $seedForm = Asn1::implicit(tagNumber: 0, content: $seed);
        $der = Asn1::sequence(
            Asn1::nonNegativeInteger(value: 0),
            Asn1::sequence(Asn1::objectIdentifier(dotted: $oid)),
            Asn1::octetString(bytes: $seedForm),
        );
        sodium_memzero(string: $seed);
        sodium_memzero(string: $seedForm);
        return $der;
    }
}
