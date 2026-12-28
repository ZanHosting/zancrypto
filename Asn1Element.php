<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto;

use ZanHosting\ZanCrypto\_enum\Asn1Type;
use function array_shift;
use function checkdate;
use function gmmktime;
use function implode;
use function intdiv;
use function mb_check_encoding;
use function ord;
use function preg_match;
use function str_contains;
use function str_pad;
use function strlen;
use function substr;
use function unpack;
use const PHP_INT_MAX;
use const STR_PAD_LEFT;

/**
 * Strict DER element decoder (X.690 Distinguished Encoding Rules): requires a
 * single-byte identifier, minimal definite length, exact bounds, and
 * constructed universal types only for SEQUENCE and SET. `read()` requires
 * exactly one element with no trailing bytes; `children()` applies the same
 * rules to constructed content. Each typed accessor enforces its type's
 * encoding rules and returns null on invalid input so untrusted data is
 * never accepted loosely.
 *
 * @internal
 */
final readonly class Asn1Element
{
    private function __construct(
        /** Identifier byte: class, constructed bit, and tag number. */ public int $identifier,
        /** Content bytes excluding identifier and length. */ public string $content,
        /** Full encoded element bytes (identifier, length, and content)—what signatures cover. */ public string $encoded,
    ) {}

    /** Decodes a single element spanning all of `$der`, or returns null if not strict DER. */
    public static function read(string $der): ?self
    {
        $offset = 0;
        $element = self::readAt(der: $der, offset: $offset);
        return $element !== null && $offset === strlen(string: $der)
            ? $element
            : null;
    }

    /**
     * Returns the child elements of a constructed element in order, or null if
     * primitive or if its content is not strict DER.
     *
     * @return list<self>|null
     */
    public function children(): ?array
    {
        if (!$this->constructed()) {
            return null;
        }
        $children = [];
        $offset = 0;
        $length = strlen(string: $this->content);
        while ($offset < $length) {
            $child = self::readAt(der: $this->content, offset: $offset);
            if ($child === null) {
                return null;
            }
            $children[] = $child;
        }
        return $children;
    }

    public function constructed(): bool
    {
        return ($this->identifier & 0x20) !== 0;
    }

    public function is(Asn1Type $type): bool
    {
        return $this->identifier === $type->value;
    }

    /** Returns true if this element has context-specific tag `[n]`, primitive or constructed. */
    public function isContext(int $tagNumber): bool
    {
        return ($this->identifier & 0xDF) === (0x80 | $tagNumber);
    }

    /** Returns the unsigned big-endian bytes of a non-negative INTEGER, or null otherwise (including negative values). */
    public function integerBytes(): ?string
    {
        return $this->is(type: Asn1Type::INTEGER)
            ? self::unsignedInteger(
                content: $this->content,
            )
            : null;
    }

    /** Returns a non-negative INTEGER if it fits in a PHP int, or null otherwise. */
    public function integerValue(): ?int
    {
        return self::fittingInt(bytes: $this->integerBytes());
    }

    public function enumeratedValue(): ?int
    {
        return $this->is(type: Asn1Type::ENUMERATED)
            ? self::fittingInt(
                bytes: self::unsignedInteger(content: $this->content),
            )
            : null;
    }

    public function booleanValue(): ?bool
    {
        if (!$this->is(type: Asn1Type::BOOLEAN)) {
            return null;
        }
        return match ($this->content) {
            "\xFF" => true,
            "\x00" => false,
            default => null,
        };
    }

    public function isNull(): bool
    {
        return $this->is(type: Asn1Type::NULL) && $this->content === '';
    }

    /** Returns an OBJECT IDENTIFIER in dotted form (such as `2.5.4.3`), or null if invalid. */
    public function objectIdentifier(): ?string
    {
        $length = strlen(string: $this->content);
        if (!$this->is(type: Asn1Type::OBJECT_IDENTIFIER) || $length === 0) {
            return null;
        }
        $arcs = [];
        $value = 0;
        $atStart = true;
        for ($position = 0; $position < $length; $position++) {
            $octet = ord(character: $this->content[$position]);
            // DER forbids redundant leading 0x80 padding bytes in OID arcs.
            if (($atStart && $octet === 0x80) || $value > (PHP_INT_MAX >> 7)) {
                return null;
            }
            $value = ($value << 7) | ($octet & 0x7F);
            $atStart = ($octet & 0x80) === 0;
            if ($atStart) {
                $arcs[] = $value;
                $value = 0;
            }
        }
        if (!$atStart) {
            return null;
        }
        $first = array_shift(array: $arcs);
        $head = $first < 80
            ? [intdiv($first, 40), $first % 40]
            : [
                2,
                $first - 80,
            ];
        return implode(separator: '.', array: [...$head, ...$arcs]);
    }

    /** Returns a BIT STRING's payload bytes when it has zero unused bits (such as keys or signatures). */
    public function bitStringOctets(): ?string
    {
        return $this->bitStringUnusedBits() === 0
            ? substr(
                string: $this->content,
                offset: 1,
            ) : null;
    }

    /** Returns the number of unused trailing bits in a BIT STRING (each required to be 0 by DER), or null if invalid. */
    public function bitStringUnusedBits(): ?int
    {
        $length = strlen(string: $this->content);
        if (!$this->is(type: Asn1Type::BIT_STRING) || $length === 0) {
            return null;
        }
        $unused = ord(character: $this->content[0]);
        if ($unused > 7 || ($length === 1 && $unused !== 0)) {
            return null;
        }
        $lastOctet = ord(character: $this->content[$length - 1]);
        $unusedAreZero =
            $unused === 0
            || ($lastOctet & ((1 << $unused) - 1)) === 0;
        return $unusedAreZero ? $unused : null;
    }

    /** Returns the raw bytes of an OCTET STRING, or null if another type. */
    public function octets(): ?string
    {
        return $this->is(type: Asn1Type::OCTET_STRING) ? $this->content : null;
    }

    /** Returns a UTF8String, PrintableString, or IA5String after checking its character set and rejecting NUL bytes. */
    public function text(): ?string
    {
        $fits = match (true) {
            $this->is(type: Asn1Type::UTF8_STRING) => mb_check_encoding(
                value: $this->content,
                encoding: 'UTF-8',
            )
                && !str_contains(haystack: $this->content, needle: "\0"),
            $this->is(type: Asn1Type::PRINTABLE_STRING) => preg_match(
                pattern: '~^[A-Za-z0-9 \'()+,\-./:=?]*$~D',
                subject: $this->content,
            ) === 1,
            $this->is(type: Asn1Type::IA5_STRING) => preg_match(
                pattern: '~^[\x01-\x7F]*$~D',
                subject: $this->content,
            ) === 1,
            default => false,
        };
        return $fits ? $this->content : null;
    }

    /**
     * Parses a UTCTime (through 2049) or GeneralizedTime (from 2050 onward) in
     * UTC to Unix seconds (RFC 5280 §4.1.2.5), or returns null if invalid.
     */
    public function time(): ?int
    {
        $pattern = match (true) {
            $this->is(type: Asn1Type::UTC_TIME) => '~^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$~D',
            $this->is(type: Asn1Type::GENERALIZED_TIME) => '~^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$~D',
            default => null,
        };
        if (
            $pattern === null
            || preg_match(
                pattern: $pattern,
                subject: $this->content,
                matches: $parts,
            ) !== 1
        ) {
            return null;
        }
        [, $year, $month, $day, $hour, $minute, $second] = $parts;
        $year = (int)$year;
        $isUtcTime = strlen(string: $parts[1]) === 2;
        if ($isUtcTime) {
            $year += $year < 50 ? 2000 : 1900;
        }
        $valid =
            ($isUtcTime || $year >= 2050)
            && checkdate(month: (int)$month, day: (int)$day, year: $year)
            && (int)$hour < 24
            && (int)$minute < 60
            && (int)$second < 60;
        if (!$valid) {
            return null;
        }
        $time = gmmktime(
            hour: (int)$hour,
            minute: (int)$minute,
            second: (int)$second,
            month: (int)$month,
            day: (int)$day,
            year: $year,
        );
        return $time === false ? null : $time;
    }

    /** Parses one strict DER element at `$offset` and advances `$offset`, or returns null if invalid. */
    private static function readAt(string $der, int &$offset): ?self
    {
        $total = strlen(string: $der);
        $start = $offset;
        if ($offset + 2 > $total) {
            return null;
        }
        $identifier = ord(character: $der[$offset]);
        $firstLengthOctet = ord(character: $der[$offset + 1]);
        $offset += 2;
        // High-tag-number form (tags >= 31) is not used by any format parsed here.
        if (($identifier & 0x1F) === 0x1F) {
            return null;
        }
        $length = $firstLengthOctet;
        if ($firstLengthOctet >= 0x80) {
            $lengthOctets = $firstLengthOctet & 0x7F;
            // 0x80 is BER indefinite length; a leading zero byte is non-minimal.
            $lengthReadable =
                $lengthOctets > 0
                && $lengthOctets <= 4
                && $offset + $lengthOctets <= $total
                && ord(character: $der[$offset]) !== 0;
            if (!$lengthReadable) {
                return null;
            }
            $length = 0;
            for ($octet = 0; $octet < $lengthOctets; $octet++) {
                $length = ($length << 8) | ord(character: $der[$offset++]);
            }
            if ($length < 0x80) {
                return null;
            }
        }
        if ($length > $total - $offset) {
            return null;
        }
        $isUniversal = ($identifier & 0xC0) === 0;
        $constructed = ($identifier & 0x20) !== 0;
        $tagNumber = $identifier & 0x1F;
        $holdsElements = $tagNumber === 16 || $tagNumber === 17;
        if ($isUniversal && $constructed !== $holdsElements) {
            return null;
        }
        $content = substr(string: $der, offset: $offset, length: $length);
        $offset += $length;
        return new self(
            identifier: $identifier,
            content: $content,
            encoded: substr(
                string: $der,
                offset: $start,
                length: $offset - $start,
            ),
        );
    }

    /** Returns unsigned bytes for a non-negative canonical INTEGER, or null if negative or over-padded. */
    private static function unsignedInteger(string $content): ?string
    {
        $length = strlen(string: $content);
        if ($length === 0) {
            return null;
        }
        $first = ord(character: $content[0]);
        $padded = $length > 1 && $first === 0;
        $negative = $first >= 0x80;
        if ($negative || ($padded && ord(character: $content[1]) < 0x80)) {
            return null;
        }
        return $padded ? substr(string: $content, offset: 1) : $content;
    }

    private static function fittingInt(?string $bytes): ?int
    {
        $fits =
            $bytes !== null
            && strlen(string: $bytes) <= 8
            && (strlen(string: $bytes) < 8 || ord(character: $bytes[0]) < 0x80);
        if (!$fits) {
            return null;
        }
        return unpack(
            format: 'J',
            string: str_pad(
                string: $bytes,
                length: 8,
                pad_string: "\x00",
                pad_type: STR_PAD_LEFT,
            ),
        )[1];
    }
}
