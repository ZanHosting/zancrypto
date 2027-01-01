<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

use LogicException;
use Uri\Rfc3986\Uri;
use ZanHosting\ZanCrypto\Asn1;
use ZanHosting\ZanCrypto\Asn1Element;
use ZanHosting\ZanCrypto\x509\_enum\X509NameKind;
use function chr;
use function filter_var;
use function inet_ntop;
use function inet_pton;
use function intdiv;
use function ord;
use function rtrim;
use function str_ends_with;
use function str_pad;
use function str_repeat;
use function str_starts_with;
use function strlen;
use function strrpos;
use function strstr;
use function strtolower;
use function substr;
use const FILTER_VALIDATE_IP;

/**
 * GeneralName entry in a certificate's Subject Alternative Name extension or
 * a CA's Name Constraints: a DNS name, email address, URI, or IP address
 * (stored as a CIDR range in constraints, such as `192.0.2.0/24`). IP
 * addresses are stored as packed bytes and prefix lengths as validated
 * integers so encoding cannot widen a range. Use `within()` to check
 * containment per RFC 5280 §4.2.1.10.
 */
final readonly class X509GeneralName
{
    private function __construct(
        public X509NameKind $kind,
        /** Human-readable representation (ranges formatted as `address/prefix`). */ public string $value,
        /** Packed IP bytes; empty for text-based kinds. */ private string $octets = '',
        /** CIDR prefix length for IP ranges; null otherwise. */ private ?int $prefix = null,
    ) {}

    public static function dns(string $name): self
    {
        return new self(kind: X509NameKind::DNS, value: $name);
    }

    /** Empty DNS name constraint, which matches every DNS name. */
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

    /** Creates a GeneralName from a validated IPv4 or IPv6 address string. */
    public static function address(string $address): self
    {
        $octets = inet_pton(ip: $address)
        ?: throw new LogicException(
            message: "{$address} is not an IP address.",
        );
        return self::fromOctets(octets: $octets, prefix: null);
    }

    /**
     * Creates a CIDR IP range normalized to its network address using a
     * validated address and prefix length.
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
     * Returns true if this name falls within `$constraint` per RFC 5280 and
     * OpenSSL matching rules: DNS names equal to or beneath the constraint
     * (all DNS names for empty constraint; strict subdomains only for a leading
     * dot), IP addresses/ranges within the range, email matching the mailbox,
     * host, or domain (leading dot), and URIs matching the host or domain
     * (leading dot). Always false across different kinds.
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
                host: $this->uriHost(),
                constraint: $constraint->value,
            ),
        };
    }

    /**
     * Returns true if `$constraint` as an excluded name rules this name out.
     * That is every name `within()` it, with or without a final dot, and also
     * a wildcard that covers the excluded DNS name (`*.example.com` for
     * `test.example.com`) and a URI whose host is no domain name, which
     * cannot be compared (RFC 5280 §4.2.1.10). Always false across different
     * kinds.
     *
     * @internal
     */
    public function excludedBy(self $constraint): bool
    {
        if ($constraint->kind !== $this->kind) {
            return false;
        }
        if ($this->kind === X509NameKind::IP) {
            return $this->within(constraint: $constraint);
        }
        if ($this->kind === X509NameKind::URI) {
            $host = rtrim(string: $this->uriHost(), characters: '.');
            $isDomainName =
                $host !== ''
                && !str_starts_with(haystack: $host, needle: '[')
                && filter_var(value: $host, filter: FILTER_VALIDATE_IP) === false;
            return !$isDomainName || self::hostWithin(host: $host, constraint: $constraint->value);
        }
        $name = rtrim(string: $this->value, characters: '.');
        $coversExcluded =
            $this->kind === X509NameKind::DNS
            && str_starts_with(haystack: $name, needle: '*.')
            && strtolower(string: (string)strstr(haystack: $constraint->value, needle: '.'))
            === strtolower(string: substr(string: $name, offset: 1));
        return $coversExcluded || new self(kind: $this->kind, value: $name)->within(constraint: $constraint);
    }

    /**
     * Formats the name in canonical `<Kind>:<value>` form (empty DNS
     * constraints render as `DNS:every name`).
     */
    public function written(): string
    {
        $value =
            $this->kind === X509NameKind::DNS && $this->value === ''
                ? 'every name'
                : $this->value;
        return "{$this->kind->prefix()}:{$value}";
    }

    /**
     * Encodes the GeneralName as DER (IA5String for text, raw bytes for IPs, address + mask for ranges).
     *
     * @internal
     */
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
     * Returns true if the element uses a GeneralName tag supported by
     * zancrypto (DNS, email, URI, or IP)—not otherName, directoryName, or
     * registeredID.
     *
     * @internal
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
     * Parses a GeneralName from a certificate SAN (`$asConstraint = false`)
     * or Name Constraints entry (`$asConstraint = true`, where IPs are ranges
     * and DNS names may be empty). Returns null if unsupported or malformed.
     *
     * @internal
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

    /** Clears all bits in `$octets` after the first `$prefix` bits. */
    private static function masked(string $octets, int $prefix): string
    {
        return $octets
            & self::mask(
                prefix: $prefix,
                length: strlen(string: $octets),
            );
    }

    /** Returns true if this IP address or range falls within `$range` of the same address family. */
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

    /** Returns true if `$name` matches `$constraint` or is a subdomain (empty matches all; leading dot matches subdomains only). */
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

    /** The host of this URI, or an empty string if it has none or is malformed. */
    private function uriHost(): string
    {
        return (string)Uri::parse(uri: $this->value)?->getHost();
    }

    /** Returns true if `$host` equals `$constraint`, or lies in its domain when `$constraint` starts with a dot. */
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

    /** Returns true if this email matches `$constraint`'s exact mailbox, host, or domain (leading dot). */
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

    /** Validates printable ASCII (IA5String); returns null for invalid bytes or empty input unless `$mayBeEmpty` is true. */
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

    /** Parses a packed address followed by a contiguous prefix mask (ones then zeros), or returns null otherwise. */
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
