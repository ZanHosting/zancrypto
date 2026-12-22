<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

/**
 * An authority's name constraints (RFC 5280 §4.2.1.10): the only names it,
 * and every authority below it, may certify, and the names none of them
 * may. A name within an excluded one is refused whatever is permitted; a
 * name of a kind no permitted name has is not limited by them.
 */
final readonly class X509NameConstraints
{
    /**
     * @param list<X509GeneralName> $permitted
     * @param list<X509GeneralName> $excluded
     */
    public function __construct(
        public array $permitted,
        public array $excluded,
    ) {}

    /** No constraints: what an authority without the extension has. */
    public static function none(): self
    {
        return new self(permitted: [], excluded: []);
    }

    /** Whether a certificate below the authority may hold `$name`, as every client checks it. */
    public function permits(X509GeneralName $name): bool
    {
        foreach ($this->excluded as $denied) {
            if ($name->within(constraint: $denied)) {
                return false;
            }
        }
        $limitsKind = false;
        foreach ($this->permitted as $allowed) {
            if ($allowed->kind !== $name->kind) {
                continue;
            }
            $limitsKind = true;
            if ($name->within(constraint: $allowed)) {
                return true;
            }
        }
        return !$limitsKind;
    }
}
