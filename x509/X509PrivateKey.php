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
 * Encodes a private key as PKCS #8 DER for storage or transport.
 *
 * For ML-DSA, OpenSSL exports both the 32-byte seed and the derived expanded
 * key by default (RFC 9881 §6 "both" form, ~4.9 KB for ML-DSA-87). Because
 * the seed alone represents the full key and is the form Go's `crypto/x509`
 * accepts (Go 1.27 rejects the other two), keys containing a seed are
 * normalized to seed-only form. Imported "expandedKey" keys cannot be reduced
 * to a seed and are kept as exported. Intermediate copies held here are zeroed;
 * ASN.1 element objects created by the parser are not.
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
        $der = OpenSslUtils::pemToDer(pem: $pem);
        sodium_memzero(string: $pem);
        $seedOnly = self::mlDsaSeedOnly(pkcs8: $der);
        if ($seedOnly === null) {
            return $der;
        }
        sodium_memzero(string: $der);
        return $seedOnly;
    }

    /**
     * Rewrites an ML-DSA key in "both" form into seed-only PKCS #8 DER;
     * returns null for any other key or form so it is kept unchanged.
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
        // Check the OID first so RSA and EC private keys are not copied out unnecessarily.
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
