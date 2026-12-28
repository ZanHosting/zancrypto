<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

use ZanHosting\ZanCrypto\_enum\Asn1Type;
use ZanHosting\ZanCrypto\Asn1;
use ZanHosting\ZanCrypto\Asn1Element;
use ZanHosting\ZanCrypto\x509\_enum\X509Oid;
use function count;
use function in_array;

/**
 * X.509 distinguished name for a certificate subject or issuer, containing
 * country, state, city, organization, unit, common name, and email attributes.
 * Attributes are written in that order (one per RDN). When parsed back, the
 * first occurrence of each known attribute is kept along with the original DER
 * encoding (used for exact issuer matching). Known attributes whose values use
 * an unsupported string type (such as BMPString) are omitted and listed in
 * `unreadAttributes`.
 */
final readonly class X509Name
{
    /** Attributes supported when building or parsing names. */
    private const array ATTRIBUTES = [
        X509Oid::COUNTRY,
        X509Oid::STATE,
        X509Oid::CITY,
        X509Oid::ORGANIZATION,
        X509Oid::UNIT,
        X509Oid::COMMON_NAME,
        X509Oid::EMAIL,
    ];

    private function __construct(
        public ?string $country,
        public ?string $state,
        public ?string $city,
        public ?string $organization,
        public ?string $unit,
        public ?string $commonName,
        public ?string $email,
        /** DER-encoded RDNSequence. */ public string $der,
        /** @var list<X509Oid> Known attributes whose string encoding is unsupported and therefore omitted above. */
        public array $unreadAttributes,
    ) {}

    /** Builds a name from its attributes, omitting any that are null. */
    public static function of(
        ?string $commonName,
        ?string $country = null,
        ?string $state = null,
        ?string $city = null,
        ?string $organization = null,
        ?string $unit = null,
        ?string $email = null,
    ): self {
        $parts = [];
        $attributes = [
            [X509Oid::COUNTRY,      $country],
            [X509Oid::STATE,        $state],
            [X509Oid::CITY,         $city],
            [X509Oid::ORGANIZATION, $organization],
            [X509Oid::UNIT,         $unit],
            [X509Oid::COMMON_NAME,  $commonName],
            [X509Oid::EMAIL,        $email],
        ];
        foreach ($attributes as [$oid, $value]) {
            if ($value === null) {
                continue;
            }
            // RFC 5280: encode country as PrintableString, email as IA5String, and all others as UTF8String.
            $encoded = match ($oid) {
                X509Oid::COUNTRY => Asn1::printableString(text: $value),
                X509Oid::EMAIL => Asn1::ia5String(text: $value),
                default => Asn1::utf8String(text: $value),
            };
            $parts[] = Asn1::setOf(
                Asn1::sequence(
                    Asn1::objectIdentifier(dotted: $oid->value),
                    $encoded,
                ),
            );
        }
        return new self(
            country: $country,
            state: $state,
            city: $city,
            organization: $organization,
            unit: $unit,
            commonName: $commonName,
            email: $email,
            der: Asn1::sequence(...$parts),
            unreadAttributes: [],
        );
    }

    /**
     * Parses a distinguished name from a certificate or CSR, or returns null if malformed.
     *
     * @internal
     */
    public static function read(Asn1Element $name): ?self
    {
        $parts = $name->is(type: Asn1Type::SEQUENCE) ? $name->children() : null;
        if ($parts === null) {
            return null;
        }
        $values = [];
        $unread = [];
        foreach ($parts as $part) {
            $attributes = $part->is(type: Asn1Type::SET)
                ? $part->children()
                : null;
            if ($attributes === null || $attributes === []) {
                return null;
            }
            foreach ($attributes as $attribute) {
                $typeAndValue = $attribute->is(type: Asn1Type::SEQUENCE)
                    ? $attribute->children()
                    : null;
                if (
                    $typeAndValue === null
                    || count(value: $typeAndValue) !== 2
                ) {
                    return null;
                }
                $oid = $typeAndValue[0]->objectIdentifier();
                if ($oid === null) {
                    return null;
                }
                $known = X509Oid::tryFrom(value: $oid);
                if (
                    $known === null
                    || !in_array(
                        needle: $known,
                        haystack: self::ATTRIBUTES,
                        strict: true,
                    )
                ) {
                    continue;
                }
                $text = $typeAndValue[1]->text();
                if ($text === null) {
                    $unread[] = $known;
                } else {
                    $values[$known->value] ??= $text;
                }
            }
        }
        return new self(
            country: $values[X509Oid::COUNTRY->value] ?? null,
            state: $values[X509Oid::STATE->value] ?? null,
            city: $values[X509Oid::CITY->value] ?? null,
            organization: $values[X509Oid::ORGANIZATION->value] ?? null,
            unit: $values[X509Oid::UNIT->value] ?? null,
            commonName: $values[X509Oid::COMMON_NAME->value] ?? null,
            email: $values[X509Oid::EMAIL->value] ?? null,
            der: $name->encoded,
            unreadAttributes: $unread,
        );
    }
}
