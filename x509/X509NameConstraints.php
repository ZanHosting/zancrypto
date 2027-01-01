<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

/**
 * Certificate authority name constraints (RFC 5280 §4.2.1.10) defining the
 * permitted and excluded namespaces for subordinate certificates. Any match
 * against an excluded subtree rejects the name regardless of permitted
 * subtrees; name kinds with no permitted constraint are unrestricted.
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

    /** Empty constraints representing a CA without a Name Constraints extension. */
    public static function none(): self
    {
        return new self(permitted: [], excluded: []);
    }

    /** Returns true if a subordinate certificate is allowed to contain `$name`. */
    public function permits(X509GeneralName $name): bool
    {
        foreach ($this->excluded as $denied) {
            if ($name->excludedBy(constraint: $denied)) {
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
