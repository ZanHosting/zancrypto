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
use function ord;
use function substr;
use function trim;

/**
 * One X.509 extension (RFC 5280 §4.2): its identifier, whether it is
 * critical, and its value, DER. The named constructors make the ones a
 * certificate authority writes.
 */
final readonly class X509Extension
{
    public function __construct(
        public string $oid,
        public bool $critical,
        /** The extension's own DER, which extnValue wraps. */ public string $value,
    ) {}

    public function der(): string
    {
        // DEFAULT FALSE is left out, as DER requires.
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

    /** An Extension; null when it is not well formed. */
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
        // An explicit FALSE is DER's DEFAULT written out, which DER forbids.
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
     * Whether the key is an authority's, and how many authorities may come below it.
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
     * What the key may do: a named bit list, its trailing zero bits left
     * out, as DER requires. Every usage written here is one of the first
     * eight bits, so one octet holds them.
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

    /** The names a certificate is for, beside its subject, which always names it too. */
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
     * The only names an authority, and every authority below it, may
     * certify, and the names none of them may: every client refuses a
     * certificate under it for any other. At least one name, of either.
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

    /** Where the certificate's authority publishes its revocation list, each a full URI. */
    public static function crlDistributionPoints(
        string $url,
        string ...$more,
    ): self {
        $points = [];
        foreach ([$url, ...$more] as $url) {
            // distributionPoint [0] is a CHOICE, so its tag is explicit; fullName [0] holds GeneralNames.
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

    /** @param non-negative-int $number */
    public static function crlNumber(int $number): self
    {
        return new self(
            oid: X509Oid::CRL_NUMBER->value,
            critical: false,
            value: Asn1::nonNegativeInteger(value: $number),
        );
    }

    public static function revocationReason(X509RevocationReason $reason): self
    {
        return new self(
            oid: X509Oid::REVOCATION_REASON->value,
            critical: false,
            value: Asn1::enumerated(value: $reason->value),
        );
    }

    /**
     * The basic constraints an extension value holds: a SEQUENCE of an
     * optional TRUE (DER leaves FALSE out) and, for an authority, an
     * optional non-negative path length, and nothing else. Null when it is
     * not that.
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
     * The names of an alternative names extension value: at least one,
     * each of a kind zancrypto knows. Null otherwise, an unknown kind
     * included, since a name zancrypto cannot read is one it cannot check.
     *
     * @return list<X509GeneralName>|null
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
     * The name constraints an extension value holds: permitted subtrees
     * [0], excluded subtrees [1] or both, in that order, each a list of at
     * least one name of a kind zancrypto knows with no minimum or maximum,
     * which RFC 5280 leaves out. Null otherwise.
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
     * What a key usage extension value lets the key do: the usages
     * zancrypto names, of a BIT STRING with at least one bit set, as RFC
     * 5280 requires. Null when it is not that.
     *
     * @return list<X509KeyUsage>|null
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
     * The key purposes of an extended key usage extension value, by their
     * dotted identifiers: at least one. Null when it is not that.
     *
     * @return list<string>|null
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

    /** A subject key identifier extension value's identifier; null when it is no non-empty OCTET STRING. */
    public static function readKeyIdentifier(string $value): ?string
    {
        $identifier = Asn1Element::read(der: $value)?->octets();
        return $identifier === null || $identifier === '' ? null : $identifier;
    }

    /**
     * Whether an extension zancrypto reads but does not interpret is well
     * formed: an authority key identifier, a non-empty list of distribution
     * points.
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
     * The addresses of the revocation lists a CRL distribution points
     * extension value names: each distribution point's full name of the URI
     * kind, in order; other kinds and forms (a directory name, a name
     * relative to the list's issuer) are passed over, as a point may hold
     * them. Null when it is not a list of distribution points.
     *
     * @return list<string>|null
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
            // distributionPoint [0] is a CHOICE, so its tag is explicit; fullName [0] holds GeneralNames.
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
                ) {
                    $addresses[] = $general->content;
                }
            }
        }
        return $addresses;
    }

    /**
     * An AuthorityKeyIdentifier: a SEQUENCE of a key identifier [0], the
     * issuer's names [1] and its serial [2], each optional and in that
     * order, the last two together or not at all.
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
     * Whether an alternative names or name constraints extension value holds
     * a name of a kind zancrypto does not read, such as an otherName or a
     * directory name: told apart from one that is not well formed, which a
     * reader of either refuses alike.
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
            // Name constraints: each subtree list, [0] or [1], holds subtrees whose first part is the name.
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
     * The names of a GeneralSubtrees: at least one, each a base name of a
     * kind zancrypto knows, alone. Null otherwise.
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
