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
 * One DER element, read strictly (X.690's distinguished rules): a
 * single-octet identifier, a definite and minimal length, and content that
 * fits, a universal type constructed only when it is a SEQUENCE or a SET.
 * read() takes exactly one element and nothing after it; children() reads
 * a constructed element's content the same way. Each typed reading checks
 * its own type's rules and answers null for anything else, so what comes
 * from outside (an imported certificate, a signing request) is trusted
 * only as far as it was checked.
 */
final readonly class Asn1Element
{
    private function __construct(
        /** The identifier octet: class, constructed bit and tag number. */ public int $identifier,
        /** The content octets. */ public string $content,
        /** The whole element as it was encoded, identifier and length included: what a signature covers. */ public string $encoded,
    ) {}

    /** The one element `$der` holds, nothing after it; null when it is not strict DER. */
    public static function read(string $der): ?self
    {
        $offset = 0;
        $element = self::readAt(der: $der, offset: $offset);
        return $element !== null && $offset === strlen(string: $der)
            ? $element
            : null;
    }

    /**
     * The elements a constructed element holds, in order; null when it is
     * primitive or its content is not strict DER.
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

    /** Whether it is context-specific [n], primitive or constructed. */
    public function isContext(int $tagNumber): bool
    {
        return ($this->identifier & 0xDF) === (0x80 | $tagNumber);
    }

    /** A non-negative INTEGER's unsigned big-endian bytes; null for any other element, a negative one included. */
    public function integerBytes(): ?string
    {
        return $this->is(type: Asn1Type::INTEGER)
            ? self::unsignedInteger(
                content: $this->content,
            )
            : null;
    }

    /** A non-negative INTEGER that fits a PHP int. */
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

    /** An OBJECT IDENTIFIER in its dotted form, such as 2.5.4.3. */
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
            // A leading 0x80 pads an arc, which DER forbids.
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

    /** A BIT STRING's octets, when none of its bits is unused, as a key's or a signature's are. */
    public function bitStringOctets(): ?string
    {
        return $this->bitStringUnusedBits() === 0
            ? substr(
                string: $this->content,
                offset: 1,
            ) : null;
    }

    /** How many bits of a BIT STRING's last octet are unused, each of them 0 as DER requires; null for anything else. */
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

    /** An OCTET STRING's octets. */
    public function octets(): ?string
    {
        return $this->is(type: Asn1Type::OCTET_STRING) ? $this->content : null;
    }

    /** A UTF8String, PrintableString or IA5String, checked against its type's characters, and holding no NUL, which no name kept as text holds. */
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
     * A UTCTime or GeneralizedTime to the second in UTC, as RFC 5280 writes
     * them, as Unix seconds: UTCTime through 2049, GeneralizedTime from 2050
     * (§4.1.2.5).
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

    /** One element at `$offset` of `$der`, moving `$offset` past it; null when it is not strict DER. */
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
        // Tag numbers of 31 and over take more octets; nothing read here uses them.
        if (($identifier & 0x1F) === 0x1F) {
            return null;
        }
        $length = $firstLengthOctet;
        if ($firstLengthOctet >= 0x80) {
            $lengthOctets = $firstLengthOctet & 0x7F;
            // 0x80 is BER's indefinite length; a leading zero octet is not minimal.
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

    /** The unsigned bytes of non-negative, canonical INTEGER content; null for negative or padded content. */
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
