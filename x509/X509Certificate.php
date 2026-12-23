<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

use OpenSSLAsymmetricKey;
use ZanHosting\ZanCrypto\_enum\Asn1Type;
use ZanHosting\ZanCrypto\Asn1;
use ZanHosting\ZanCrypto\Asn1Element;
use ZanHosting\ZanCrypto\x509\_enum\X509Digest;
use ZanHosting\ZanCrypto\x509\_enum\X509KeyType;
use ZanHosting\ZanCrypto\x509\_enum\X509KeyUsage;
use ZanHosting\ZanCrypto\x509\_enum\X509Oid;
use ZanHosting\ZanCrypto\x509\_enum\X509ReadFailure;
use function array_slice;
use function count;
use function strlen;

/**
 * X.509 certificate (RFC 5280): `sign()` writes a v3 certificate and `read()`
 * parses strictly. Parsing interprets CA-relevant extensions (basic
 * constraints, key usage and extended key usage, alternative names, name
 * constraints, and key identifiers) and rejects certificates when any known
 * extension is malformed or any unknown extension is marked critical
 * (RFC 5280 §4.2). Certificates with unsupported public key types still parse,
 * with `$publicKey->type` set to null so callers can decide how to handle them.
 */
final readonly class X509Certificate
{
    /** Extensions whose structure `read()` validates even without interpreting them. */
    private const array CHECKED = [
        X509Oid::AUTHORITY_KEY_IDENTIFIER->value => true,
    ];

    /** Maximum serial number length allowed by RFC 5280, in bytes. */
    private const int LONGEST_SERIAL = 20;

    /**
     * @param list<X509GeneralName> $alternativeNames
     * @param list<X509KeyUsage>|null $keyUsages
     * @param list<string> $keyPurposes
     */
    private function __construct(
        public string $der,
        /** DER-encoded tbsCertificate bytes covered by the signature. */
        public string $tbsDer,
        /** Serial number as unsigned big-endian bytes. */
        public string $serial,
        public X509Name $issuer,
        public X509Name $subject,
        /** Unix seconds. */ public int $notBefore,
        /** Unix seconds. */ public int $notAfter,
        public X509PublicKey $publicKey,
        /** Whether this certificate belongs to a certificate authority. */ public bool $isAuthority,
        /** Maximum subordinate CA depth; null if unlimited or not a CA. */
        public ?int $pathLength,
        /** Subject alternative names in addition to the subject DN. */
        public array $alternativeNames,
        /** Names this CA and its subordinates may certify; unrestricted if extension is absent. */
        public X509NameConstraints $nameConstraints,
        public ?string $subjectKeyIdentifier,
        /** Permitted key usages; null if the extension is absent (unrestricted). */
        public ?array $keyUsages,
        /** Extended key usage OIDs; empty if unrestricted. */
        public array $keyPurposes,
        /** @var list<string> CRL distribution point URIs; empty if none are listed. */
        public array $revocationListAddresses,
        private Asn1Element $signatureAlgorithm,
        private string $signature,
    ) {}

    /**
     * Signs a v3 certificate for `$subjectKey` using the issuer's private key.
     * For a self-signed certificate, pass the same DN for issuer and subject
     * and the subject's own private key.
     *
     * @param string $serial Positive unsigned big-endian bytes (at most 20 bytes).
     * @param list<X509Extension> $extensions
     */
    public static function sign(
        string $serial,
        X509Name $issuer,
        X509Name $subject,
        int $notBefore,
        int $notAfter,
        X509PublicKey $subjectKey,
        array $extensions,
        OpenSSLAsymmetricKey $issuerPrivateKey,
        X509KeyType $issuerKeyType,
        X509Digest $digest,
    ): string {
        $algorithm = $issuerKeyType->signatureAlgorithm(digest: $digest);
        $fields = [
            Asn1::explicit(
                tagNumber: 0,
                element: Asn1::nonNegativeInteger(
                    value: 2,
                ),
            ),
            Asn1::integer(unsignedBytes: $serial),
            $algorithm,
            $issuer->der,
            Asn1::sequence(
                Asn1::time(unixSeconds: $notBefore),
                Asn1::time(unixSeconds: $notAfter),
            ),
            $subject->der,
            $subjectKey->der,
        ];
        // Omit empty extensions field: RFC 5280 requires at least one extension when present.
        if ($extensions !== []) {
            $encoded = [];
            foreach ($extensions as $extension) {
                $encoded[] = $extension->der();
            }
            $fields[] = Asn1::explicit(
                tagNumber: 3,
                element: Asn1::sequence(...$encoded),
            );
        }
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

    /** Parses a DER-encoded certificate strictly, or returns null if invalid. */
    public static function read(string $der): ?self
    {
        $read = self::readOrFailure(der: $der);
        return $read instanceof self ? $read : null;
    }

    /** Parses a DER-encoded certificate strictly, or returns the first validation failure encountered. */
    public static function readOrFailure(string $der): self|X509ReadFailure
    {
        $certificate = Asn1Element::read(der: $der);
        if ($certificate === null) {
            return X509ReadFailure::NOT_DER;
        }
        $parts = $certificate->is(type: Asn1Type::SEQUENCE)
            ? $certificate->children()
            : null;
        if ($parts === null || count(value: $parts) !== 3) {
            return X509ReadFailure::NOT_A_CERTIFICATE;
        }
        [$tbs, $algorithm, $signatureBits] = $parts;
        $signature = $signatureBits->bitStringOctets();
        $fields = $tbs->is(type: Asn1Type::SEQUENCE) ? $tbs->children() : null;
        if ($signature === null || $fields === null) {
            return X509ReadFailure::NOT_A_CERTIFICATE;
        }
        // v1 certificates omit the version field; v2 and v3 use [0], which DER forbids encoding for default v1.
        $version = 0;
        if (isset($fields[0]) && $fields[0]->isContext(tagNumber: 0)) {
            $versionParts = $fields[0]->children();
            $version =
                $versionParts !== null
                && count(value: $versionParts) === 1
                    ? $versionParts[0]->integerValue()
                    : null;
            $version = $version === 0 ? null : $version;
            $fields = array_slice(array: $fields, offset: 1);
        }
        if ($version === null || $version > 2) {
            return X509ReadFailure::VERSION;
        }
        if (count(value: $fields) < 6) {
            return X509ReadFailure::NOT_A_CERTIFICATE;
        }
        [
            $serialElement,
            $innerAlgorithm,
            $issuerElement,
            $validityElement,
            $subjectElement,
            $keyElement,
        ] = $fields;
        $serial = $serialElement->integerBytes();
        $validity = $validityElement->is(type: Asn1Type::SEQUENCE)
            ? $validityElement->children()
            : null;
        $twoTimes = $validity !== null && count(value: $validity) === 2;
        $notBefore = $twoTimes ? $validity[0]->time() : null;
        $notAfter = $twoTimes ? $validity[1]->time() : null;
        $issuer = X509Name::read(name: $issuerElement);
        $subject = X509Name::read(name: $subjectElement);
        $publicKey = X509PublicKey::read(spki: $keyElement);
        $extensions = self::extensions(
            rest: array_slice(
                array: $fields,
                offset: 6,
            ),
            version: $version,
        );
        // At most 20 bytes (RFC 5280 §4.1.2.2); accept serial 0 for compatibility with legacy root certificates as the RFC recommends.
        if (
            $serial === null
            || strlen(string: $serial) > self::LONGEST_SERIAL
        ) {
            return X509ReadFailure::SERIAL;
        }
        if ($innerAlgorithm->encoded !== $algorithm->encoded) {
            return X509ReadFailure::ALGORITHMS_DIFFER;
        }
        if ($notBefore === null || $notAfter === null) {
            return X509ReadFailure::VALIDITY;
        }
        if ($issuer === null || $subject === null) {
            return X509ReadFailure::NAME;
        }
        if ($publicKey === null) {
            return X509ReadFailure::PUBLIC_KEY;
        }
        if ($extensions === null) {
            return X509ReadFailure::EXTENSIONS;
        }
        $constraints = new X509BasicConstraints(
            authority: false,
            pathLength: null,
        );
        $alternativeNames = [];
        $nameConstraints = X509NameConstraints::none();
        $keyIdentifier = null;
        $keyUsages = null;
        $keyPurposes = [];
        $revocationListAddresses = [];
        foreach ($extensions as $oid => $extension) {
            switch ($oid) {
                case X509Oid::BASIC_CONSTRAINTS->value:
                    $constraints = X509Extension::readBasicConstraints(
                        value: $extension->value,
                    );
                    $understood = $constraints !== null;
                    break;
                case X509Oid::ALTERNATIVE_NAMES->value:
                    $alternativeNames = X509Extension::readAlternativeNames(
                        value: $extension->value,
                    );
                    $understood = $alternativeNames !== null;
                    break;
                case X509Oid::NAME_CONSTRAINTS->value:
                    $nameConstraints = X509Extension::readNameConstraints(
                        value: $extension->value,
                    );
                    $understood = $nameConstraints !== null;
                    break;
                case X509Oid::KEY_USAGE->value:
                    $keyUsages = X509Extension::readKeyUsages(
                        value: $extension->value,
                    );
                    $understood = $keyUsages !== null;
                    break;
                case X509Oid::EXTENDED_KEY_USAGE->value:
                    $keyPurposes = X509Extension::readKeyPurposes(
                        value: $extension->value,
                    );
                    $understood = $keyPurposes !== null;
                    break;
                case X509Oid::CRL_DISTRIBUTION_POINTS->value:
                    $revocationListAddresses = X509Extension::readRevocationListAddresses(
                        value: $extension->value,
                    );
                    $understood = $revocationListAddresses !== null;
                    break;
                case X509Oid::SUBJECT_KEY_IDENTIFIER->value:
                    $keyIdentifier = X509Extension::readKeyIdentifier(
                        value: $extension->value,
                    );
                    $understood = $keyIdentifier !== null;
                    break;
                default:
                    // Extensions whose structure we check, or unknown extensions (allowed only when non-critical).
                    if (!isset(self::CHECKED[$oid]) && $extension->critical) {
                        return X509ReadFailure::UNKNOWN_CRITICAL_EXTENSION;
                    }
                    $understood =
                        !isset(self::CHECKED[$oid])
                        || X509Extension::wellFormed(
                            oid: $oid,
                            value: $extension->value,
                        );
            }
            if (!$understood) {
                $namesExtension =
                    $oid === X509Oid::ALTERNATIVE_NAMES->value
                    || $oid === X509Oid::NAME_CONSTRAINTS->value;
                return $namesExtension
                && X509Extension::holdsUnreadNameKind(
                    oid: X509Oid::from(value: $oid),
                    value: $extension->value,
                )
                    ? X509ReadFailure::UNREAD_NAME_KIND
                    : X509ReadFailure::MALFORMED_EXTENSION;
            }
        }
        return new self(
            der: $der,
            tbsDer: $tbs->encoded,
            serial: $serial,
            issuer: $issuer,
            subject: $subject,
            notBefore: $notBefore,
            notAfter: $notAfter,
            publicKey: $publicKey,
            isAuthority: $constraints->authority,
            pathLength: $constraints->pathLength,
            alternativeNames: $alternativeNames,
            nameConstraints: $nameConstraints,
            subjectKeyIdentifier: $keyIdentifier,
            keyUsages: $keyUsages,
            keyPurposes: $keyPurposes,
            revocationListAddresses: $revocationListAddresses,
            signatureAlgorithm: $algorithm,
            signature: $signature,
        );
    }

    /** Returns true if this certificate's signature verifies under `$issuerKey`. */
    public function signedWith(X509PublicKey $issuerKey): bool
    {
        return X509Signature::verify(
            signed: $this->tbsDer,
            signature: $this->signature,
            algorithm: $this->signatureAlgorithm,
            key: $issuerKey,
        );
    }

    /** Returns the digest used for this certificate's signature, or null if the algorithm is unsupported. */
    public function signatureDigest(): ?X509Digest
    {
        return X509Signature::digestOf(algorithm: $this->signatureAlgorithm);
    }

    /**
     * Parses v3 extensions `[3]` keyed by OID after any optional v2/v3 unique
     * identifiers `[1]` and `[2]`, each appearing at most once and in order.
     * Returns null if malformed or duplicated (forbidden by RFC 5280).
     *
     * @param list<Asn1Element> $rest
     *
     * @return array<string, X509Extension>|null
     */
    private static function extensions(array $rest, int $version): ?array
    {
        $byOid = [];
        $nextTag = 1;
        foreach ($rest as $element) {
            $tagNumber = null;
            foreach ([1, 2, 3] as $tag) {
                if ($element->isContext(tagNumber: $tag)) {
                    $tagNumber = $tag;
                }
            }
            $allowed =
                $tagNumber !== null
                && $tagNumber >= $nextTag
                && $version >= ($tagNumber === 3 ? 2 : 1);
            if (!$allowed) {
                return null;
            }
            $nextTag = $tagNumber + 1;
            if ($tagNumber !== 3) {
                continue;
            }
            $holder = $element->children();
            $list = $holder !== null
            && count(value: $holder) === 1
            && $holder[0]->is(type: Asn1Type::SEQUENCE)
                ? $holder[0]->children()
                : null;
            if ($list === null || $list === []) {
                return null;
            }
            foreach ($list as $item) {
                $extension = X509Extension::read(extension: $item);
                if ($extension === null || isset($byOid[$extension->oid])) {
                    return null;
                }
                $byOid[$extension->oid] = $extension;
            }
        }
        return $byOid;
    }
}
