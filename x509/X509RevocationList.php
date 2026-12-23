<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

use OpenSSLAsymmetricKey;
use ZanHosting\ZanCrypto\Asn1;
use ZanHosting\ZanCrypto\x509\_enum\X509Digest;
use ZanHosting\ZanCrypto\x509\_enum\X509KeyType;
use ZanHosting\ZanCrypto\x509\_enum\X509RevocationReason;

/** Signs X.509 v2 certificate revocation lists (RFC 5280 §5). */
final class X509RevocationList
{
    private function __construct() {}

    /**
     * Signs a CRL listing every certificate in `$revoked`, valid from
     * `$thisUpdate` until `$nextUpdate`.
     *
     * @param list<X509RevokedCertificate> $revoked
     * @param non-negative-int $number Monotonically increasing CRL sequence number.
     */
    public static function sign(
        X509Name $issuer,
        int $thisUpdate,
        int $nextUpdate,
        array $revoked,
        int $number,
        string $authorityKeyIdentifier,
        OpenSSLAsymmetricKey $issuerPrivateKey,
        X509KeyType $issuerKeyType,
        X509Digest $digest,
    ): string {
        $algorithm = $issuerKeyType->signatureAlgorithm(digest: $digest);
        $entries = [];
        foreach ($revoked as $certificate) {
            $entry = [
                Asn1::integer(unsignedBytes: $certificate->serial),
                Asn1::time(unixSeconds: $certificate->revokedAt),
            ];
            // Omit the reasonCode extension when the reason is unspecified (RFC 5280 §5.3.1).
            if ($certificate->reason !== X509RevocationReason::UNSPECIFIED) {
                $entry[] = Asn1::sequence(
                    X509Extension::revocationReason(
                        reason: $certificate->reason,
                    )->der(),
                );
            }
            $entries[] = Asn1::sequence(...$entry);
        }
        $fields = [
            Asn1::nonNegativeInteger(value: 1),
            $algorithm,
            $issuer->der,
            Asn1::time(unixSeconds: $thisUpdate),
            Asn1::time(unixSeconds: $nextUpdate),
        ];
        // Omit revokedCertificates entirely when the list is empty.
        if ($entries !== []) {
            $fields[] = Asn1::sequence(...$entries);
        }
        $fields[] = Asn1::explicit(
            tagNumber: 0,
            element: Asn1::sequence(
                X509Extension::authorityKeyIdentifier(
                    identifier: $authorityKeyIdentifier,
                )->der(),
                X509Extension::crlNumber(number: $number)->der(),
            ),
        );
        $tbs = Asn1::sequence(...$fields);
        return Asn1::sequence(
            $tbs,
            $algorithm,
            Asn1::bitString(
                bytes: X509Signature::sign(
                    signed: $tbs,
                    privateKey: $issuerPrivateKey,
                    digest: $digest,
                ),
            ),
        );
    }
}
