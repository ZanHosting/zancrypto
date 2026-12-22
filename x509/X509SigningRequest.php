<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

use OpenSSLAsymmetricKey;
use ZanHosting\ZanCrypto\_enum\Asn1Type;
use ZanHosting\ZanCrypto\Asn1;
use ZanHosting\ZanCrypto\Asn1Element;
use ZanHosting\ZanCrypto\x509\_enum\X509Digest;
use ZanHosting\ZanCrypto\x509\_enum\X509KeyType;
use ZanHosting\ZanCrypto\x509\_enum\X509Oid;
use function count;

/**
 * A certificate signing request (PKCS #10, RFC 2986): sign() writes one
 * for a key held here, read() reads one strictly. Its own signature,
 * which proves its maker holds the key, is checked with signedBySelf()
 * before anything signs it.
 */
final readonly class X509SigningRequest
{
    /**
     * @param array<string, X509Extension> $extensions The extensions it asks for, by their dotted identifier.
     * @param list<X509GeneralName>|null $alternativeNames The alternative names it asks for; null when one is of a kind zancrypto does not know, or they are malformed.
     */
    private function __construct(
        public string $der,
        public X509Name $subject,
        public X509PublicKey $publicKey,
        public array $extensions,
        public ?array $alternativeNames,
        private string $infoDer,
        private Asn1Element $signatureAlgorithm,
        private string $signature,
    ) {}

    /** @param list<X509Extension> $extensions What it asks its certificate to hold. */
    public static function sign(
        X509Name $subject,
        X509PublicKey $publicKey,
        array $extensions,
        OpenSSLAsymmetricKey $privateKey,
        X509KeyType $keyType,
        X509Digest $digest,
    ): string {
        $attributes = '';
        if ($extensions !== []) {
            $encoded = [];
            foreach ($extensions as $extension) {
                $encoded[] = $extension->der();
            }
            $attributes = Asn1::sequence(
                Asn1::objectIdentifier(
                    dotted: X509Oid::EXTENSION_REQUEST->value,
                ),
                Asn1::setOf(Asn1::sequence(...$encoded)),
            );
        }
        $info = Asn1::sequence(
            Asn1::nonNegativeInteger(value: 0),
            $subject->der,
            $publicKey->der,
            Asn1::implicit(
                tagNumber: 0,
                content: $attributes,
                constructed: true,
            ),
        );
        $algorithm = $keyType->signatureAlgorithm(digest: $digest);
        return Asn1::sequence(
            $info,
            $algorithm,
            Asn1::bitString(
                bytes: X509Signature::sign(
                    signed: $info,
                    privateKey: $privateKey,
                    digest: $digest,
                ),
            ),
        );
    }

    /** A signing request, DER; null when it is not one, strictly. */
    public static function read(string $der): ?self
    {
        $request = Asn1Element::read(der: $der);
        $parts = $request?->is(type: Asn1Type::SEQUENCE)
            ? $request->children()
            : null;
        if ($parts === null || count(value: $parts) !== 3) {
            return null;
        }
        [$info, $algorithm, $signatureBits] = $parts;
        $fields = $info->is(type: Asn1Type::SEQUENCE)
            ? $info->children()
            : null;
        $signature = $signatureBits->bitStringOctets();
        if (
            $fields === null
            || count(value: $fields) !== 4
            || $signature === null
        ) {
            return null;
        }
        [$version, $subjectElement, $keyElement, $attributes] = $fields;
        $subject = X509Name::read(name: $subjectElement);
        $publicKey = X509PublicKey::read(spki: $keyElement);
        $extensions = $attributes->constructed()
        && $attributes->isContext(
            tagNumber: 0,
        )
            ? self::requestedExtensions(attributes: $attributes)
            : null;
        $requestedNames =
            $extensions[X509Oid::ALTERNATIVE_NAMES->value]
            ?? null;
        $alternativeNames = $requestedNames === null
            ? []
            : X509Extension::readAlternativeNames(
                value: $requestedNames->value,
            );
        // Names it asks for that zancrypto cannot read do not refuse it: a signer may give the names itself.
        $wellFormed =
            $version->integerValue() === 0
            && $subject !== null
            && $publicKey !== null
            && $extensions !== null;
        if (!$wellFormed) {
            return null;
        }
        return new self(
            der: $der,
            subject: $subject,
            publicKey: $publicKey,
            extensions: $extensions,
            alternativeNames: $alternativeNames,
            infoDer: $info->encoded,
            signatureAlgorithm: $algorithm,
            signature: $signature,
        );
    }

    /** Whether its own key signed it, which proves its maker holds that key. */
    public function signedBySelf(): bool
    {
        return X509Signature::verify(
            signed: $this->infoDer,
            signature: $this->signature,
            algorithm: $this->signatureAlgorithm,
            key: $this->publicKey,
        );
    }

    /**
     * The extensions an extensionRequest attribute asks for; other
     * attributes are left alone. Null when malformed.
     *
     * @return array<string, X509Extension>|null
     */
    private static function requestedExtensions(Asn1Element $attributes): ?array
    {
        $byOid = [];
        $list = $attributes->children();
        if ($list === null) {
            return null;
        }
        foreach ($list as $attribute) {
            $typeAndValues = $attribute->is(type: Asn1Type::SEQUENCE)
                ? $attribute->children()
                : null;
            if ($typeAndValues === null || count(value: $typeAndValues) !== 2) {
                return null;
            }
            if (
                $typeAndValues[0]->objectIdentifier()
                !== X509Oid::EXTENSION_REQUEST->value
            ) {
                continue;
            }
            $values = $typeAndValues[1]->is(type: Asn1Type::SET)
                ? $typeAndValues[1]->children()
                : null;
            $requested = $values !== null
            && count(value: $values) === 1
            && $values[0]->is(type: Asn1Type::SEQUENCE)
                ? $values[0]->children()
                : null;
            if ($requested === null) {
                return null;
            }
            foreach ($requested as $item) {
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
