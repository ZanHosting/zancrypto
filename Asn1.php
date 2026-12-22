<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto;

use LogicException;
use ZanHosting\ZanCrypto\_enum\Asn1Type;
use function array_slice;
use function chr;
use function explode;
use function gmdate;
use function implode;
use function ltrim;
use function ord;
use function pack;
use function sort;
use function strlen;
use function substr;
use const SORT_STRING;

/**
 * DER writing (X.690's distinguished rules), the encoding X.509
 * certificates, signing requests, revocation lists and keys are made of.
 * Each function returns one whole element: its identifier, a definite and
 * minimal length, its content. Integers are canonical, a SET OF's elements
 * sorted, and times UTC as RFC 5280 writes them. Asn1Element reads, and
 * strictly.
 */
final class Asn1
{
    private function __construct() {}

    /**
     * One element: its identifier octet, then its length and content.
     *
     * @param int<0, 255> $identifier
     */
    public static function element(int $identifier, string $content): string
    {
        return (
            chr(codepoint: $identifier)
                . self::length(
                    length: strlen(
                        string: $content,
                    ),
                )
                . $content
        );
    }

    /** A definite length: one octet below 128, else its octets after a count. */
    public static function length(int $length): string
    {
        if ($length < 0) {
            throw new LogicException(
                message: 'A DER length is never negative.',
            );
        }
        if ($length < 0x80) {
            return chr(codepoint: $length);
        }
        $octets = ltrim(string: pack('J', $length), characters: "\x00");
        // The first octet's top bit says a count follows; its other seven bits are the count.
        return (
            chr(codepoint: 0x80 | (strlen(string: $octets) & 0x7F))
                . $octets
        );
    }

    public static function sequence(string ...$elements): string
    {
        return self::element(
            identifier: Asn1Type::SEQUENCE->value,
            content: implode(separator: '', array: $elements),
        );
    }

    /** A SET OF, its elements in ascending order of their encodings, as DER requires. */
    public static function setOf(string ...$elements): string
    {
        sort(array: $elements, flags: SORT_STRING);
        return self::element(
            identifier: Asn1Type::SET->value,
            content: implode(separator: '', array: $elements),
        );
    }

    /** An INTEGER from its unsigned big-endian bytes: canonical, and positive. */
    public static function integer(string $unsignedBytes): string
    {
        $bytes = ltrim(string: $unsignedBytes, characters: "\x00");
        if ($bytes === '' || (ord(character: $bytes[0]) & 0x80) !== 0) {
            $bytes = "\x00" . $bytes;
        }
        return self::element(
            identifier: Asn1Type::INTEGER->value,
            content: $bytes,
        );
    }

    /** @param non-negative-int $value */
    public static function nonNegativeInteger(int $value): string
    {
        return self::integer(unsignedBytes: pack('J', $value));
    }

    /** @param non-negative-int $value */
    public static function enumerated(int $value): string
    {
        $integer = self::nonNegativeInteger(value: $value);
        return (
            chr(codepoint: Asn1Type::ENUMERATED->value)
                . substr(
                    string: $integer,
                    offset: 1,
                )
        );
    }

    public static function boolean(bool $value): string
    {
        return self::element(
            identifier: Asn1Type::BOOLEAN->value,
            content: $value ? "\xFF" : "\x00",
        );
    }

    /**
     * A BIT STRING of whole octets, or with `$unusedBits` of its last
     * octet unused, as a key usage's named bits are; the unused bits are 0.
     *
     * @param int<0, 7> $unusedBits
     */
    public static function bitString(string $bytes, int $unusedBits = 0): string
    {
        return self::element(
            identifier: Asn1Type::BIT_STRING->value,
            content: chr(codepoint: $unusedBits) . $bytes,
        );
    }

    public static function octetString(string $bytes): string
    {
        return self::element(
            identifier: Asn1Type::OCTET_STRING->value,
            content: $bytes,
        );
    }

    public static function null(): string
    {
        return self::element(identifier: Asn1Type::NULL->value, content: '');
    }

    /** An OBJECT IDENTIFIER from its dotted form, such as 2.5.4.3. */
    public static function objectIdentifier(string $dotted): string
    {
        $arcs = [];
        foreach (explode(separator: '.', string: $dotted) as $arc) {
            $arcs[] = (int)$arc;
        }
        $content = self::base128(value: ($arcs[0] * 40) + $arcs[1]);
        foreach (array_slice(array: $arcs, offset: 2) as $arc) {
            $content .= self::base128(value: $arc);
        }
        return self::element(
            identifier: Asn1Type::OBJECT_IDENTIFIER->value,
            content: $content,
        );
    }

    public static function utf8String(string $text): string
    {
        return self::element(
            identifier: Asn1Type::UTF8_STRING->value,
            content: $text,
        );
    }

    public static function printableString(string $text): string
    {
        return self::element(
            identifier: Asn1Type::PRINTABLE_STRING->value,
            content: $text,
        );
    }

    public static function ia5String(string $text): string
    {
        return self::element(
            identifier: Asn1Type::IA5_STRING->value,
            content: $text,
        );
    }

    /**
     * A time as RFC 5280 writes it (§4.1.2.5): UTCTime through 2049,
     * GeneralizedTime from 2050, both to the second in UTC.
     */
    public static function time(int $unixSeconds): string
    {
        $year = (int)gmdate(format: 'Y', timestamp: $unixSeconds);
        // DER writes a time with a four-digit year: a later or negative one is a broken call.
        if ($year < 0 || $year > 9999) {
            throw new LogicException(
                message: "Time {$unixSeconds} falls outside the years an ASN.1 time writes.",
            );
        }
        $isUtcTime = $year >= 1950 && $year < 2050;
        return $isUtcTime
            ? self::element(
                identifier: Asn1Type::UTC_TIME->value,
                content: gmdate(format: 'ymdHis', timestamp: $unixSeconds) . 'Z',
            )
            : self::element(
                identifier: Asn1Type::GENERALIZED_TIME->value,
                content: gmdate(format: 'YmdHis', timestamp: $unixSeconds) . 'Z',
            );
    }

    /**
     * A context-specific EXPLICIT tag [n] around a whole element.
     *
     * @param int<0, 30> $tagNumber One octet holds a tag number up to 30.
     */
    public static function explicit(int $tagNumber, string $element): string
    {
        return self::element(identifier: 0xA0 | $tagNumber, content: $element);
    }

    /**
     * A context-specific IMPLICIT tag [n] in place of an element's own
     * identifier: `$content` is that element's content.
     *
     * @param int<0, 30> $tagNumber One octet holds a tag number up to 30.
     */
    public static function implicit(
        int $tagNumber,
        string $content,
        bool $constructed = false,
    ): string {
        return self::element(
            identifier: ($constructed ? 0xA0 : 0x80) | $tagNumber,
            content: $content,
        );
    }

    /** One arc of an OBJECT IDENTIFIER, base 128, high bit set on all but its last octet. */
    private static function base128(int $value): string
    {
        $octets = chr(codepoint: $value & 0x7F);
        $value >>= 7;
        while ($value > 0) {
            $octets = chr(codepoint: 0x80 | ($value & 0x7F)) . $octets;
            $value >>= 7;
        }
        return $octets;
    }
}
