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
 * An X.509 certificate (RFC 5280): sign() writes a v3 one, read() reads
 * one strictly. Reading interprets the extensions a certificate authority
 * needs (basic constraints, key usage and purposes, alternative names,
 * name constraints, key identifiers) and refuses a certificate when one of
 * them, or another it knows, is malformed, or when an extension it does
 * not know is critical, as RFC 5280 §4.2 requires. A certificate whose
 * public key is of a type zancrypto does not support still reads, with a
 * key that has no type, so whoever reads it decides.
 */
final readonly class X509Certificate
{
    /** The extensions read() checks the shape of, beside those it interprets. */
    private const array CHECKED = [
        X509Oid::AUTHORITY_KEY_IDENTIFIER->value => true,
    ];

    /** The longest serial number RFC 5280 allows, in octets. */
    private const int LONGEST_SERIAL = 20;

    /**
     * @param list<X509GeneralName> $alternativeNames
     * @param list<X509KeyUsage>|null $keyUsages
     * @param list<string> $keyPurposes
     */
    private function __construct(
        public string $der,
        /** The to-be-signed part, DER: what the signature covers. */
        public string $tbsDer,
        /** The serial number's unsigned big-endian bytes. */
        public string $serial,
        public X509Name $issuer,
        public X509Name $subject,
        /** Unix seconds. */ public int $notBefore,
        /** Unix seconds. */ public int $notAfter,
        public X509PublicKey $publicKey,
        /** Whether its key is an authority's. */ public bool $isAuthority,
        /** How many authorities may come below it; null for no limit, or for no authority. */
        public ?int $pathLength,
        /** The names it is for beside its subject. */
        public array $alternativeNames,
        /** The names it, and every authority below it, may certify; none for an authority without the extension. */
        public X509NameConstraints $nameConstraints,
        public ?string $subjectKeyIdentifier,
        /** What its key may do; null when it names nothing, which limits nothing. */
        public ?array $keyUsages,
        /** What its key may be used for beyond its key usage, by the purposes' dotted identifiers; empty for anything. */
        public array $keyPurposes,
        /** @var list<string> Where its revocation lists are, as its CRL distribution points name them by URI; empty for none. */
        public array $revocationListAddresses,
        private Asn1Element $signatureAlgorithm,
        private string $signature,
    ) {}

    /**
     * A certificate for `$subjectKey`, signed by the issuer's private key.
     * For a self-signed one, the issuer is the subject and the key its own.
     *
     * @param string $serial Unsigned big-endian bytes: positive, at most 20 octets.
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
        // An empty extensions list is left out: RFC 5280 wants at least one when it is there.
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

    /** A certificate, DER; null when it is not one, strictly. */
    public static function read(string $der): ?self
    {
        $read = self::readOrFailure(der: $der);
        return $read instanceof self ? $read : null;
    }

    /** A certificate, DER, or the first check it fails, for whoever says why it was refused. */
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
        // A v1 certificate has no version field; v2 and v3 have [0], which DER never writes for v1, its default.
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
        // At most 20 octets (RFC 5280 §4.1.2.2); a serial of 0, which some old roots still carry, reads, as the RFC asks of whoever reads certificates.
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
                    // One it checks the shape of, or one it does not know, which may be skipped only when not critical.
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

    /** Whether `$issuerKey` signed it. */
    public function signedWith(X509PublicKey $issuerKey): bool
    {
        return X509Signature::verify(
            signed: $this->tbsDer,
            signature: $this->signature,
            algorithm: $this->signatureAlgorithm,
            key: $issuerKey,
        );
    }

    /** The digest its signature is made over; null for an algorithm zancrypto does not support. */
    public function signatureDigest(): ?X509Digest
    {
        return X509Signature::digestOf(algorithm: $this->signatureAlgorithm);
    }

    /**
     * The extensions of a v3 certificate's [3], by identifier, after the
     * unique identifiers [1] and [2] a v2 or v3 certificate may hold, each
     * at most once and in that order. Null when malformed or repeated,
     * which RFC 5280 forbids.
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
