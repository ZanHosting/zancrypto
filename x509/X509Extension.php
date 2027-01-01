<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

use LogicException;
use ZanHosting\ZanCrypto\_enum\Asn1Type;
use ZanHosting\ZanCrypto\Asn1;
use ZanHosting\ZanCrypto\Asn1Element;
use ZanHosting\ZanCrypto\x509\_enum\X509KeyUsage;
use ZanHosting\ZanCrypto\x509\_enum\X509NameKind;
use ZanHosting\ZanCrypto\x509\_enum\X509Oid;
use ZanHosting\ZanCrypto\x509\_enum\X509RevocationReason;
use function array_shift;
use function chr;
use function count;
use function implode;
use function in_array;
use function intdiv;
use function max;
use function mb_check_encoding;
use function ord;
use function substr;
use function trim;

/**
 * Single X.509 extension (RFC 5280 §4.2): OID, critical flag, and DER value.
 * Named constructors build the standard extensions written by a CA.
 */
final readonly class X509Extension
{
    public function __construct(
        public string $oid,
        public bool $critical,
        /** DER-encoded extension value wrapped inside `extnValue`. */ public string $value,
    ) {}

    /** @internal */
    public function der(): string
    {
        // DER requires omitting DEFAULT FALSE.
        return $this->critical
            ? Asn1::sequence(
                Asn1::objectIdentifier(dotted: $this->oid),
                Asn1::boolean(value: true),
                Asn1::octetString(bytes: $this->value),
            )
            : Asn1::sequence(
                Asn1::objectIdentifier(dotted: $this->oid),
                Asn1::octetString(bytes: $this->value),
            );
    }

    /**
     * Parses an Extension element, or returns null if malformed.
     *
     * @internal
     */
    public static function read(Asn1Element $extension): ?self
    {
        $parts = $extension->is(type: Asn1Type::SEQUENCE)
            ? $extension->children()
            : null;
        $count = $parts === null ? 0 : count(value: $parts);
        if ($count !== 2 && $count !== 3) {
            return null;
        }
        $oid = $parts[0]->objectIdentifier();
        $critical = $count === 3 ? $parts[1]->booleanValue() : false;
        $value = $parts[$count - 1]->octets();
        // DER forbids explicitly encoding DEFAULT FALSE.
        $wellFormed =
            $oid !== null
            && $value !== null
            && $critical !== null
            && ($count === 2 || $critical);
        return $wellFormed
            ? new self(
                oid: $oid,
                critical: $critical,
                value: $value,
            )
            : null;
    }

    /**
     * Basic constraints extension marking whether the key belongs to a CA and
     * limiting how many subordinate CAs may appear below it.
     *
     * @param int<0, max>|null $pathLength
     */
    public static function basicConstraints(
        bool $authority,
        ?int $pathLength = null,
    ): self {
        $parts = [];
        if ($authority) {
            $parts[] = Asn1::boolean(value: true);
        }
        if ($authority && $pathLength !== null) {
            $parts[] = Asn1::nonNegativeInteger(value: $pathLength);
        }
        return new self(
            oid: X509Oid::BASIC_CONSTRAINTS->value,
            critical: true,
            value: Asn1::sequence(...$parts),
        );
    }

    /**
     * Key usage extension as a DER named bit list with trailing zero bits
     * stripped. All usages encoded here lie in the first eight bits, so one
     * byte suffices.
     */
    public static function keyUsage(
        X509KeyUsage $usage,
        X509KeyUsage ...$more,
    ): self {
        $bits = 0;
        $highest = 0;
        foreach ([$usage, ...$more] as $usage) {
            $bits |= 0x80 >> $usage->value;
            $highest = max($highest, $usage->value);
        }
        return new self(
            oid: X509Oid::KEY_USAGE->value,
            critical: true,
            value: Asn1::bitString(
                bytes: chr(codepoint: $bits & 0xFF),
                unusedBits: 7 - $highest,
            ),
        );
    }

    public static function extendedKeyUsage(
        X509Oid $purpose,
        X509Oid ...$more,
    ): self {
        $oids = [];
        foreach ([$purpose, ...$more] as $purpose) {
            $oids[] = Asn1::objectIdentifier(dotted: $purpose->value);
        }
        return new self(
            oid: X509Oid::EXTENDED_KEY_USAGE->value,
            critical: false,
            value: Asn1::sequence(...$oids),
        );
    }

    public static function subjectKeyIdentifier(string $identifier): self
    {
        return new self(
            oid: X509Oid::SUBJECT_KEY_IDENTIFIER->value,
            critical: false,
            value: Asn1::octetString(bytes: $identifier),
        );
    }

    public static function authorityKeyIdentifier(string $identifier): self
    {
        return new self(
            oid: X509Oid::AUTHORITY_KEY_IDENTIFIER->value,
            critical: false,
            value: Asn1::sequence(
                Asn1::implicit(tagNumber: 0, content: $identifier),
            ),
        );
    }

    /** Subject Alternative Name extension listing additional identities alongside the subject DN. */
    public static function alternativeNames(
        X509GeneralName $name,
        X509GeneralName ...$more,
    ): self {
        $encoded = [];
        foreach ([$name, ...$more] as $name) {
            $encoded[] = $name->der();
        }
        return new self(
            oid: X509Oid::ALTERNATIVE_NAMES->value,
            critical: false,
            value: Asn1::sequence(...$encoded),
        );
    }

    /**
     * Name Constraints extension limiting which names this CA and its
     * subordinates may certify (and which are forbidden). At least one
     * permitted or excluded name is required.
     */
    public static function nameConstraints(
        X509NameConstraints $constraints,
    ): self {
        if ($constraints->permitted === [] && $constraints->excluded === []) {
            throw new LogicException(
                message: 'Name constraints need a permitted or an excluded name.',
            );
        }
        $parts = [];
        foreach ([0 => $constraints->permitted, 1 => $constraints->excluded] as $tagNumber => $names) {
            if ($names === []) {
                continue;
            }
            $subtrees = [];
            foreach ($names as $name) {
                $subtrees[] = Asn1::sequence($name->der());
            }
            $parts[] = Asn1::implicit(
                tagNumber: $tagNumber,
                content: implode(separator: '', array: $subtrees),
                constructed: true,
            );
        }
        return new self(
            oid: X509Oid::NAME_CONSTRAINTS->value,
            critical: true,
            value: Asn1::sequence(...$parts),
        );
    }

    /** CRL Distribution Points extension listing full URIs where revocation lists are published. */
    public static function crlDistributionPoints(
        string $url,
        string ...$more,
    ): self {
        $points = [];
        foreach ([$url, ...$more] as $url) {
            // distributionPoint [0] is a CHOICE, so its tag is explicit; fullName [0] contains GeneralNames.
            $points[] = Asn1::sequence(
                Asn1::explicit(
                    tagNumber: 0,
                    element: Asn1::implicit(
                        tagNumber: 0,
                        content: X509GeneralName::uri(uri: $url)->der(),
                        constructed: true,
                    ),
                ),
            );
        }
        return new self(
            oid: X509Oid::CRL_DISTRIBUTION_POINTS->value,
            critical: false,
            value: Asn1::sequence(...$points),
        );
    }

    /**
     * @param non-negative-int $number
     *
     * @internal
     */
    public static function crlNumber(int $number): self
    {
        return new self(
            oid: X509Oid::CRL_NUMBER->value,
            critical: false,
            value: Asn1::nonNegativeInteger(value: $number),
        );
    }

    /** @internal */
    public static function revocationReason(X509RevocationReason $reason): self
    {
        return new self(
            oid: X509Oid::REVOCATION_REASON->value,
            critical: false,
            value: Asn1::enumerated(value: $reason->value),
        );
    }

    /**
     * Parses a Basic Constraints extension value: a SEQUENCE containing an
     * optional `TRUE` (DER omits `FALSE`) and, for CAs, an optional
     * non-negative `pathLenConstraint`. Returns null otherwise.
     *
     * @internal
     */
    public static function readBasicConstraints(string $value): ?X509BasicConstraints
    {
        $constraints = Asn1Element::read(der: $value);
        $parts = $constraints?->is(type: Asn1Type::SEQUENCE)
            ? $constraints->children()
            : null;
        if ($parts === null || count(value: $parts) > 2) {
            return null;
        }
        $authority = false;
        if ($parts !== [] && $parts[0]->is(type: Asn1Type::BOOLEAN)) {
            if ($parts[0]->booleanValue() !== true) {
                return null;
            }
            $authority = true;
            array_shift(array: $parts);
        }
        if ($parts === []) {
            return new X509BasicConstraints(
                authority: $authority,
                pathLength: null,
            );
        }
        $pathLength = $parts[0]->integerValue();
        $wellFormed =
            $authority
            && $pathLength !== null
            && count(value: $parts) === 1;
        return $wellFormed
            ? new X509BasicConstraints(
                authority: true,
                pathLength: $pathLength,
            ) : null;
    }

    /**
     * Parses a Subject Alternative Name extension value: at least one name of
     * a kind supported by zancrypto. Returns null otherwise (including for
     * unknown kinds, since unreadable names cannot be checked).
     *
     * @return list<X509GeneralName>|null
     *
     * @internal
     */
    public static function readAlternativeNames(string $value): ?array
    {
        $list = Asn1Element::read(der: $value);
        $elements = $list?->is(type: Asn1Type::SEQUENCE)
            ? $list->children()
            : null;
        if ($elements === null || $elements === []) {
            return null;
        }
        $names = [];
        foreach ($elements as $element) {
            $name = X509GeneralName::read(name: $element, asConstraint: false);
            if ($name === null) {
                return null;
            }
            $names[] = $name;
        }
        return $names;
    }

    /**
     * Parses a Name Constraints extension value: `permittedSubtrees [0]`,
     * `excludedSubtrees [1]`, or both in that order, each containing at least
     * one supported base name with no minimum/maximum (as RFC 5280 requires).
     * Returns null otherwise.
     *
     * @internal
     */
    public static function readNameConstraints(string $value): ?X509NameConstraints
    {
        $constraints = Asn1Element::read(der: $value);
        $parts = $constraints?->is(type: Asn1Type::SEQUENCE)
            ? $constraints->children()
            : null;
        if ($parts === null || $parts === []) {
            return null;
        }
        $lists = [];
        $nextTag = 0;
        foreach ($parts as $part) {
            $tagNumber = $part->isContext(tagNumber: 0)
                ? 0
                : (
                    $part->isContext(
                        tagNumber: 1,
                    )
                            ? 1
                            : null
                );
            $names = $tagNumber !== null
            && $tagNumber >= $nextTag
            && $part->constructed()
                ? self::subtreeNames(subtrees: $part)
                : null;
            if ($names === null) {
                return null;
            }
            $lists[$tagNumber] = $names;
            $nextTag = $tagNumber + 1;
        }
        return new X509NameConstraints(
            permitted: $lists[0] ?? [],
            excluded: $lists[1] ?? [],
        );
    }

    /**
     * Parses a Key Usage extension value as a BIT STRING with at least one bit
     * set (as RFC 5280 requires). Returns null otherwise.
     *
     * @return list<X509KeyUsage>|null
     *
     * @internal
     */
    public static function readKeyUsages(string $value): ?array
    {
        $bits = Asn1Element::read(der: $value);
        $octets =
            $bits !== null && $bits->bitStringUnusedBits() !== null
                ? substr(string: $bits->content, offset: 1)
                : '';
        if (trim(string: $octets, characters: "\x00") === '') {
            return null;
        }
        $usages = [];
        foreach (X509KeyUsage::cases() as $usage) {
            $octet = ord(
                character: $octets[intdiv($usage->value, 8)] ?? "\x00",
            );
            if (($octet & (0x80 >> ($usage->value % 8))) !== 0) {
                $usages[] = $usage;
            }
        }
        return $usages;
    }

    /**
     * Parses an Extended Key Usage extension value: at least one dotted OID.
     * Returns null otherwise.
     *
     * @return list<string>|null
     *
     * @internal
     */
    public static function readKeyPurposes(string $value): ?array
    {
        $list = Asn1Element::read(der: $value);
        $items = $list?->is(type: Asn1Type::SEQUENCE)
            ? $list->children()
            : null;
        if ($items === null || $items === []) {
            return null;
        }
        $purposes = [];
        foreach ($items as $item) {
            $purpose = $item->objectIdentifier();
            if ($purpose === null) {
                return null;
            }
            $purposes[] = $purpose;
        }
        return $purposes;
    }

    /**
     * Parses a Subject Key Identifier extension value, or returns null if not a non-empty OCTET STRING.
     *
     * @internal
     */
    public static function readKeyIdentifier(string $value): ?string
    {
        $identifier = Asn1Element::read(der: $value)?->octets();
        return $identifier === null || $identifier === '' ? null : $identifier;
    }

    /**
     * Checks the structure of an extension zancrypto validates without
     * interpreting (currently Authority Key Identifier).
     *
     * @internal
     */
    public static function wellFormed(string $oid, string $value): bool
    {
        $element = Asn1Element::read(der: $value);
        if ($element === null) {
            return false;
        }
        return match ($oid) {
            X509Oid::AUTHORITY_KEY_IDENTIFIER->value => self::authorityKeyIdentifierFits(
                identifier: $element,
            ),
            default => false,
        };
    }

    /**
     * Extracts URI full-name entries in order from a CRL Distribution Points
     * extension, skipping other name kinds and forms (such as directory names
     * or relative names) and a URI that isn't ASCII text, as RFC 5280 asks.
     * Returns null if malformed.
     *
     * @return list<string>|null
     *
     * @internal
     */
    public static function readRevocationListAddresses(string $value): ?array
    {
        $element = Asn1Element::read(der: $value);
        $points = $element?->is(type: Asn1Type::SEQUENCE)
            ? $element->children()
            : null;
        if ($points === null || $points === []) {
            return null;
        }
        $addresses = [];
        foreach ($points as $point) {
            $parts = $point->is(type: Asn1Type::SEQUENCE)
                ? $point->children()
                : null;
            if ($parts === null) {
                return null;
            }
            // distributionPoint [0] is a CHOICE, so its tag is explicit; fullName [0] contains GeneralNames.
            $name = isset($parts[0]) && $parts[0]->isContext(tagNumber: 0)
                ? $parts[0]->children()[0] ?? null
                : null;
            $fullName = $name !== null && $name->isContext(tagNumber: 0)
                ? $name->children() ?? []
                : [];
            foreach ($fullName as $general) {
                if (
                    !$general->constructed()
                    && $general->isContext(
                        tagNumber: X509NameKind::URI->value,
                    )
                    && mb_check_encoding(
                        value: $general->content,
                        encoding: 'ASCII',
                    )
                ) {
                    $addresses[] = $general->content;
                }
            }
        }
        return $addresses;
    }

    /**
     * Validates an AuthorityKeyIdentifier SEQUENCE: optional key identifier
     * `[0]`, issuer names `[1]`, and serial `[2]` in order, where `[1]` and
     * `[2]` must appear together or not at all.
     */
    private static function authorityKeyIdentifierFits(Asn1Element $identifier): bool
    {
        $parts = $identifier->is(type: Asn1Type::SEQUENCE)
            ? $identifier->children()
            : null;
        if ($parts === null) {
            return false;
        }
        $tags = [];
        foreach ($parts as $part) {
            $tagNumber = null;
            foreach ([0 => false, 1 => true, 2 => false] as $tag => $constructed) {
                if (
                    $part->isContext(tagNumber: $tag)
                    && $part->constructed() === $constructed
                ) {
                    $tagNumber = $tag;
                }
            }
            if (
                $tagNumber === null
                || (
                    $tags !== []
                    && $tagNumber <= $tags[count(value: $tags) - 1]
                )
            ) {
                return false;
            }
            $tags[] = $tagNumber;
        }
        return (
            in_array(needle: 1, haystack: $tags, strict: true) === in_array(
                needle: 2,
                haystack: $tags,
                strict: true,
            )
        );
    }

    /**
     * Returns true if a SAN or Name Constraints extension contains a name kind
     * zancrypto does not support (such as `otherName` or `directoryName`),
     * distinguishing unsupported kinds from malformed encodings.
     *
     * @internal
     */
    public static function holdsUnreadNameKind(
        X509Oid $oid,
        string $value,
    ): bool {
        $outer = Asn1Element::read(der: $value);
        $elements = $outer?->is(type: Asn1Type::SEQUENCE)
            ? $outer->children()
            : null;
        $names = [];
        foreach ($elements ?? [] as $element) {
            if ($oid === X509Oid::ALTERNATIVE_NAMES) {
                $names[] = $element;
                continue;
            }
            // Name constraints: each subtree list ([0] or [1]) holds subtrees whose first element is the base name.
            foreach ($element->children() ?? [] as $subtree) {
                $base = $subtree->is(type: Asn1Type::SEQUENCE)
                    ? $subtree->children()
                    : null;
                if (isset($base[0])) {
                    $names[] = $base[0];
                }
            }
        }
        foreach ($names as $name) {
            if (!X509GeneralName::ofReadKind(name: $name)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Parses a GeneralSubtrees list: at least one entry, each containing only
     * a supported base name. Returns null otherwise.
     *
     * @return list<X509GeneralName>|null
     */
    private static function subtreeNames(Asn1Element $subtrees): ?array
    {
        $list = $subtrees->children();
        if ($list === null || $list === []) {
            return null;
        }
        $names = [];
        foreach ($list as $subtree) {
            $base = $subtree->is(type: Asn1Type::SEQUENCE)
                ? $subtree->children()
                : null;
            $name =
                $base !== null && count(value: $base) === 1
                    ? X509GeneralName::read(name: $base[0], asConstraint: true)
                    : null;
            if ($name === null) {
                return null;
            }
            $names[] = $name;
        }
        return $names;
    }
}
