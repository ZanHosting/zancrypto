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
 * Strict DER encoder (X.690 Distinguished Encoding Rules), used for X.509
 * certificates, signing requests, revocation lists, and keys. Each method
 * returns a complete element with its identifier, minimal definite length, and
 * content. Integers are canonical, SET OF elements are sorted, and timestamps
 * use UTC as specified in RFC 5280. See Asn1Element for strict decoding.
 *
 * @internal
 */
final class Asn1
{
    private function __construct() {}

    /**
     * Encodes a single element: identifier byte, length, and content.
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

    /** Encodes a definite DER length: one byte below 128, or a length-of-length byte followed by big-endian bytes. */
    private static function length(int $length): string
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
        // High bit marks long form; the lower 7 bits give the number of length bytes that follow.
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

    /** Encodes a SET OF with elements sorted in ascending byte order as required by DER. */
    public static function setOf(string ...$elements): string
    {
        sort(array: $elements, flags: SORT_STRING);
        return self::element(
            identifier: Asn1Type::SET->value,
            content: implode(separator: '', array: $elements),
        );
    }

    /** Encodes a canonical positive INTEGER from unsigned big-endian bytes. */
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
     * Encodes a BIT STRING of whole bytes, or with `$unusedBits` trailing zero
     * bits in the final byte (for example, key usage bit lists).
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

    /** Encodes an OBJECT IDENTIFIER from dotted notation (such as `2.5.4.3`). */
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
     * Encodes a UTC timestamp per RFC 5280 §4.1.2.5: UTCTime through 2049,
     * GeneralizedTime from 2050 onward.
     */
    public static function time(int $unixSeconds): string
    {
        $year = (int)gmdate(format: 'Y', timestamp: $unixSeconds);
        // DER timestamps require a four-digit year; anything outside 0–9999 is a caller bug.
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
     * Wraps a complete element in a context-specific EXPLICIT tag `[n]`.
     *
     * @param int<0, 30> $tagNumber Single-byte tags support values 0–30.
     */
    public static function explicit(int $tagNumber, string $element): string
    {
        return self::element(identifier: 0xA0 | $tagNumber, content: $element);
    }

    /**
     * Wraps `$content` in a context-specific IMPLICIT tag `[n]`, replacing
     * the element's original identifier byte.
     *
     * @param int<0, 30> $tagNumber Single-byte tags support values 0–30.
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

    /** Encodes one OBJECT IDENTIFIER arc in base-128 with the continuation bit set on all but the last byte. */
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
