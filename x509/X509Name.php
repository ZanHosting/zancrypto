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
 * A certificate's subject or issuer: a distinguished name made of the
 * attributes an authority's form names (country, state, city,
 * organization, unit, common name, email). Written in that order, one
 * attribute to each part; read back keeping the first of each attribute
 * it knows, with the name's own encoding, which an issuer is matched by.
 * An attribute it knows whose value is not text it reads, such as a
 * BMPString, is left out and named in `unreadAttributes`.
 */
final readonly class X509Name
{
    /** The attributes a name is made of here. */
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
        /** The name, DER (an RDNSequence). */ public string $der,
        /** @var list<X509Oid> The attributes it knows whose values are not text it reads, left out above. */
        public array $unreadAttributes,
    ) {}

    /** A name from its attributes, each left out when null. */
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
            // RFC 5280: a country is PrintableString, an email IA5String, the rest UTF8String.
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

    /** A name as a certificate or signing request holds it; null when it is not one. */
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
