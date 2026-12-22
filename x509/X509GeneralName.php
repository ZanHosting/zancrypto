<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

use LogicException;
use ZanHosting\ZanCrypto\Asn1;
use ZanHosting\ZanCrypto\Asn1Element;
use ZanHosting\ZanCrypto\x509\_enum\X509NameKind;
use function chr;
use function inet_ntop;
use function inet_pton;
use function intdiv;
use function ord;
use function parse_url;
use function str_ends_with;
use function str_pad;
use function str_repeat;
use function str_starts_with;
use function strlen;
use function strrpos;
use function strtolower;
use function substr;
use const PHP_URL_HOST;

/**
 * One name of a certificate's alternative names, or of an authority's name
 * constraints: a DNS name, an email address or a URI as text, or an IP
 * address, which in a constraint is a range (192.0.2.0/24). An address is
 * kept as its octets and a range's prefix as a number within its family,
 * so its encoding can never widen it; text is checked by whoever makes the
 * name. within() says whether a name lies within a constraint, as RFC 5280
 * §4.2.1.10 has every client check it.
 */
final readonly class X509GeneralName
{
    private function __construct(
        public X509NameKind $kind,
        /** As a person reads it: a range written address/prefix. */ public string $value,
        /** An address's octets; empty for text. */ private string $octets = '',
        /** A range's prefix; null for anything else. */ private ?int $prefix = null,
    ) {}

    public static function dns(string $name): self
    {
        return new self(kind: X509NameKind::DNS, value: $name);
    }

    /** The empty DNS name, which as a constraint stands for every DNS name. */
    public static function everyDnsName(): self
    {
        return new self(kind: X509NameKind::DNS, value: '');
    }

    public static function email(string $address): self
    {
        return new self(kind: X509NameKind::EMAIL, value: $address);
    }

    public static function uri(string $uri): self
    {
        return new self(kind: X509NameKind::URI, value: $uri);
    }

    /** An IP address, IPv4 or IPv6, which its caller has checked. */
    public static function address(string $address): self
    {
        $octets = inet_pton(ip: $address)
        ?: throw new LogicException(
            message: "{$address} is not an IP address.",
        );
        return self::fromOctets(octets: $octets, prefix: null);
    }

    /**
     * An IP range: an address and how many of its leading bits the range
     * keeps, which its caller has checked; written from its first address.
     */
    public static function range(string $address, int $prefix): self
    {
        $octets = inet_pton(ip: $address)
        ?: throw new LogicException(
            message: "{$address} is not an IP address.",
        );
        if ($prefix < 0 || $prefix > strlen(string: $octets) * 8) {
            throw new LogicException(
                message: "/{$prefix} does not fit {$address}.",
            );
        }
        return self::fromOctets(
            octets: self::masked(octets: $octets, prefix: $prefix),
            prefix: $prefix,
        );
    }

    /**
     * Whether this name lies within `$constraint`, a name of an authority's
     * name constraints, as RFC 5280 and OpenSSL match them: a DNS name equal
     * to it or below it (every one, for the empty name; only below it, for
     * one written with a leading dot); an address or range within its
     * range; an email address that is its mailbox, at its host, or at a
     * host in its domain (written with a leading dot); a URI whose host is
     * it, or in its domain (written with a leading dot). Never for a
     * constraint of another kind.
     */
    public function within(self $constraint): bool
    {
        if ($constraint->kind !== $this->kind) {
            return false;
        }
        return match ($this->kind) {
            X509NameKind::IP => $this->addressWithin(range: $constraint),
            X509NameKind::DNS => self::dnsWithin(
                name: $this->value,
                constraint: $constraint->value,
            ),
            X509NameKind::EMAIL => $this->emailWithin(
                constraint: $constraint->value,
            ),
            X509NameKind::URI => self::hostWithin(
                host: (string)parse_url(
                    url: $this->value,
                    component: PHP_URL_HOST,
                ),
                constraint: $constraint->value,
            ),
        };
    }

    /**
     * The name in canonical text form: its kind's
     * prefix, a colon and the name; the empty DNS name of a constraint, which
     * stands for every one, as such.
     */
    public function written(): string
    {
        $value =
            $this->kind === X509NameKind::DNS && $this->value === ''
                ? 'every name'
                : $this->value;
        return "{$this->kind->prefix()}:{$value}";
    }

    /** The GeneralName, DER: text as IA5String, an address as its octets, a range's followed by its mask. */
    public function der(): string
    {
        if ($this->kind !== X509NameKind::IP) {
            return Asn1::implicit(
                tagNumber: $this->kind->value,
                content: $this->value,
            );
        }
        $content = $this->octets;
        if ($this->prefix !== null) {
            $content .= self::mask(
                prefix: $this->prefix,
                length: strlen(
                    string: $this->octets,
                ),
            );
        }
        return Asn1::implicit(
            tagNumber: X509NameKind::IP->value,
            content: $content,
        );
    }

    /**
     * Whether a GeneralName is of a kind zancrypto reads (a DNS name, an
     * email address, a URI or an IP address), whether or not it reads:
     * not an otherName, a directory name, a registered ID or the like.
     */
    public static function ofReadKind(Asn1Element $name): bool
    {
        if ($name->constructed()) {
            return false;
        }
        foreach (X509NameKind::cases() as $kind) {
            if ($name->isContext(tagNumber: $kind->value)) {
                return true;
            }
        }
        return false;
    }

    /**
     * A GeneralName as a certificate holds it: an alternative name
     * (`$asConstraint` false), or a name of its name constraints (true),
     * where an address is a range and a DNS name may be empty. Null for a
     * name of any other kind, or one that is not well formed.
     */
    public static function read(Asn1Element $name, bool $asConstraint): ?self
    {
        foreach (X509NameKind::cases() as $kind) {
            if (
                $name->constructed()
                || !$name->isContext(
                    tagNumber: $kind->value,
                )
            ) {
                continue;
            }
            if ($kind === X509NameKind::IP) {
                return $asConstraint
                    ? self::readRange(octets: $name->content)
                    : self::readAddress(octets: $name->content);
            }
            return self::readText(
                kind: $kind,
                text: $name->content,
                mayBeEmpty: $asConstraint && $kind === X509NameKind::DNS,
            );
        }
        return null;
    }

    private static function fromOctets(string $octets, ?int $prefix): self
    {
        $address = (string)inet_ntop(ip: $octets);
        return new self(
            kind: X509NameKind::IP,
            value: $prefix === null
                ? $address
                : "{$address}/{$prefix}",
            octets: $octets,
            prefix: $prefix,
        );
    }

    /** `$octets` with every bit after the first `$prefix` cleared. */
    private static function masked(string $octets, int $prefix): string
    {
        return $octets
            & self::mask(
                prefix: $prefix,
                length: strlen(string: $octets),
            );
    }

    /** Whether this address, or range, lies within `$range`, of the same family. */
    private function addressWithin(self $range): bool
    {
        $bits = strlen(string: $this->octets) * 8;
        $rangePrefix = $range->prefix ?? $bits;
        return (
            strlen(string: $range->octets) === strlen(string: $this->octets)
                && ($this->prefix ?? $bits) >= $rangePrefix
                && self::masked(octets: $this->octets, prefix: $rangePrefix)
                === self::masked(octets: $range->octets, prefix: $rangePrefix)
        );
    }

    /** Whether a DNS name is a constraint's or below it: every name, for the empty one; only below it, for one with a leading dot. */
    private static function dnsWithin(string $name, string $constraint): bool
    {
        $name = strtolower(string: $name);
        $constraint = strtolower(string: $constraint);
        if ($constraint === '' || $name === $constraint) {
            return $constraint === ''
                || !str_starts_with(
                    haystack: $constraint,
                    needle: '.',
                );
        }
        return str_ends_with(
            haystack: $name,
            needle: str_starts_with(haystack: $constraint, needle: '.')
                ? $constraint
                : ".{$constraint}",
        );
    }

    /** Whether a host is a constraint's host, or lies in its domain when it has a leading dot. */
    private static function hostWithin(string $host, string $constraint): bool
    {
        $host = strtolower(string: $host);
        $constraint = strtolower(string: $constraint);
        return str_starts_with(haystack: $constraint, needle: '.')
            ? strlen(
                string: $host,
            ) > strlen(string: $constraint)
            && str_ends_with(haystack: $host, needle: $constraint)
            : $host
            === $constraint;
    }

    /** Whether this email address is a constraint's mailbox, its local part exactly, or at its host or a host in its domain. */
    private function emailWithin(string $constraint): bool
    {
        $at = strrpos(haystack: $this->value, needle: '@');
        $local = $at === false
            ? ''
            : substr(
                string: $this->value,
                offset: 0,
                length: $at,
            );
        $host = $at === false
            ? ''
            : substr(
                string: $this->value,
                offset: $at + 1,
            );
        $constraintAt = strrpos(haystack: $constraint, needle: '@');
        if ($constraintAt === false) {
            return self::hostWithin(host: $host, constraint: $constraint);
        }
        return (
            $local === substr(
                string: $constraint,
                offset: 0,
                length: $constraintAt,
            )
                && strtolower(string: $host) === strtolower(
                    string: substr(string: $constraint, offset: $constraintAt + 1),
                )
        );
    }

    private static function mask(int $prefix, int $length): string
    {
        $mask = str_repeat(string: "\xFF", times: intdiv($prefix, 8));
        if ($prefix % 8 !== 0) {
            $mask .= chr(codepoint: (0xFF << (8 - ($prefix % 8))) & 0xFF);
        }
        return str_pad(string: $mask, length: $length, pad_string: "\x00");
    }

    /** Printable ASCII, as IA5String names are; null for anything else, and for nothing unless it `$mayBeEmpty`. */
    private static function readText(
        X509NameKind $kind,
        string $text,
        bool $mayBeEmpty,
    ): ?self {
        $length = strlen(string: $text);
        for ($position = 0; $position < $length; $position++) {
            $octet = ord(character: $text[$position]);
            if ($octet < 0x21 || $octet > 0x7E) {
                return null;
            }
        }
        return $length === 0 && !$mayBeEmpty
            ? null
            : new self(
                kind: $kind,
                value: $text,
            );
    }

    private static function readAddress(string $octets): ?self
    {
        $length = strlen(string: $octets);
        return $length === 4 || $length === 16
            ? self::fromOctets(
                octets: $octets,
                prefix: null,
            ) : null;
    }

    /** An address and its mask, the mask ones then zeros; null for anything else. */
    private static function readRange(string $octets): ?self
    {
        $length = strlen(string: $octets);
        if ($length !== 8 && $length !== 32) {
            return null;
        }
        $half = intdiv($length, 2);
        $mask = substr(string: $octets, offset: $half);
        $prefix = 0;
        while (
            $prefix < $half * 8
            && (
                ord(character: $mask[intdiv($prefix, 8)])
                & (
                    0x80
                    >> (
                        $prefix
                        % 8
                    )
                )
            ) !== 0
        ) {
            $prefix++;
        }
        if (self::mask(prefix: $prefix, length: $half) !== $mask) {
            return null;
        }
        return self::fromOctets(
            octets: substr(
                string: $octets,
                offset: 0,
                length: $half,
            ),
            prefix: $prefix,
        );
    }
}
