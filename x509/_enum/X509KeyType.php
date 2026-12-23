<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509\_enum;

use LogicException;
use OpenSSLAsymmetricKey;
use RuntimeException;
use SensitiveParameter;
use ZanHosting\ZanCrypto\Asn1;
use ZanHosting\ZanCrypto\OpenSslUtils;
use ZanHosting\ZanUtils\_interface\SameInEveryLanguage;
use function openssl_pkey_get_private;
use function openssl_pkey_new;
use function random_bytes;
use function sodium_memzero;
use const OPENSSL_KEYTYPE_EC;
use const OPENSSL_KEYTYPE_RSA;

/**
 * Key types supported by zancrypto's X.509 helpers: RSA (2048/3072/4096),
 * ECDSA (P-256/P-384/P-521), and ML-DSA (FIPS 204). Other types such as
 * Ed25519 or SLH-DSA have no enum case and are treated as unsupported.
 */
enum X509KeyType: int implements SameInEveryLanguage
{
    case RSA_2048 = 1;
    case RSA_3072 = 2;
    case RSA_4096 = 3;
    case EC_P256 = 4;
    case EC_P384 = 5;
    case EC_P521 = 6;
    case ML_DSA_44 = 7;
    case ML_DSA_65 = 8;
    case ML_DSA_87 = 9;

    public function label(): string
    {
        return match ($this) {
            self::RSA_2048 => 'RSA 2048',
            self::RSA_3072 => 'RSA 3072',
            self::RSA_4096 => 'RSA 4096',
            self::EC_P256 => 'EC P-256',
            self::EC_P384 => 'EC P-384',
            self::EC_P521 => 'EC P-521',
            self::ML_DSA_44 => 'ML-DSA-44',
            self::ML_DSA_65 => 'ML-DSA-65',
            self::ML_DSA_87 => 'ML-DSA-87',
        };
    }

    public function isRsa(): bool
    {
        return match ($this) {
            self::RSA_2048, self::RSA_3072, self::RSA_4096 => true,
            self::EC_P256, self::EC_P384, self::EC_P521, self::ML_DSA_44, self::ML_DSA_65, self::ML_DSA_87 => false,
        };
    }

    public function isMlDsa(): bool
    {
        return match ($this) {
            self::ML_DSA_44, self::ML_DSA_65, self::ML_DSA_87 => true,
            self::RSA_2048, self::RSA_3072, self::RSA_4096, self::EC_P256, self::EC_P384, self::EC_P521 => false,
        };
    }

    /** ML-DSA public key byte length (FIPS 204 Table 2), or null for other key types. */
    public function mlDsaPublicKeyLength(): ?int
    {
        return match ($this) {
            self::ML_DSA_44 => 1312,
            self::ML_DSA_65 => 1952,
            self::ML_DSA_87 => 2592,
            default => null,
        };
    }

    /** OID identifying an ML-DSA key and its signatures, or null for other key types. */
    public function mlDsaOid(): ?X509Oid
    {
        return match ($this) {
            self::ML_DSA_44 => X509Oid::ML_DSA_44,
            self::ML_DSA_65 => X509Oid::ML_DSA_65,
            self::ML_DSA_87 => X509Oid::ML_DSA_87,
            default => null,
        };
    }

    /**
     * Default digest matched to the key's strength: SHA-384 from RSA-4096 and
     * P-384 upward (exceeding SHA-256's 128-bit strength), and PURE for ML-DSA.
     */
    public function defaultDigest(): X509Digest
    {
        return match ($this) {
            self::RSA_4096, self::EC_P384 => X509Digest::SHA384,
            self::EC_P521 => X509Digest::SHA512,
            self::ML_DSA_44, self::ML_DSA_65, self::ML_DSA_87 => X509Digest::PURE,
            self::RSA_2048, self::RSA_3072, self::EC_P256 => X509Digest::SHA256,
        };
    }

    /** Returns true if this key type can sign with `$digest` (ML-DSA uses only PURE; RSA/EC use SHA digests). */
    public function signsOver(X509Digest $digest): bool
    {
        return $this->isMlDsa() === ($digest === X509Digest::PURE);
    }

    /**
     * Resolves the effective digest when `$asked` comes from a profile or
     * default. ML-DSA always uses `PURE` because profiles span multiple CA
     * types; RSA/EC keys use `$asked`, or fall back to `defaultDigest()` when
     * null or `PURE`. Callers requesting an explicit digest should validate
     * with `signsOver()` first.
     */
    public function digestFor(?X509Digest $asked): X509Digest
    {
        if ($this->isMlDsa()) {
            return X509Digest::PURE;
        }
        return $asked === null || $asked === X509Digest::PURE
            ? $this->defaultDigest()
            : $asked;
    }

    /** Generates a new private key of this type. */
    public function newPrivateKey(): OpenSSLAsymmetricKey
    {
        $options = match ($this) {
            self::RSA_2048 => self::rsa(bits: 2048),
            self::RSA_3072 => self::rsa(bits: 3072),
            self::RSA_4096 => self::rsa(bits: 4096),
            self::EC_P256 => self::curve(name: 'prime256v1'),
            self::EC_P384 => self::curve(name: 'secp384r1'),
            self::EC_P521 => self::curve(name: 'secp521r1'),
            self::ML_DSA_44, self::ML_DSA_65, self::ML_DSA_87 => null,
        };
        if ($options === null) {
            return $this->newMlDsaKey();
        }
        return (
            openssl_pkey_new(options: $options)
                ?: throw new RuntimeException(
                    message: "OpenSSL could not make a {$this->label()} key.",
                )
        );
    }

    /** Returns the DER AlgorithmIdentifier for signatures made by this key over `$digest`. */
    public function signatureAlgorithm(X509Digest $digest): string
    {
        $mlDsa = $this->mlDsaOid();
        if (!$this->signsOver(digest: $digest)) {
            throw new LogicException(
                message: "A {$this->label()} key does not sign over {$digest->name}.",
            );
        }
        if ($mlDsa !== null) {
            // No parameters (RFC 9881 §2).
            return Asn1::sequence(
                Asn1::objectIdentifier(dotted: $mlDsa->value),
            );
        }
        if (!$this->isRsa()) {
            $ecdsa = match ($digest) {
                X509Digest::SHA256 => X509Oid::ECDSA_WITH_SHA256,
                X509Digest::SHA384 => X509Oid::ECDSA_WITH_SHA384,
                X509Digest::SHA512 => X509Oid::ECDSA_WITH_SHA512,
                X509Digest::PURE => throw new LogicException(),
            };
            return Asn1::sequence(
                Asn1::objectIdentifier(dotted: $ecdsa->value),
            );
        }
        $rsa = match ($digest) {
            X509Digest::SHA256 => X509Oid::SHA256_WITH_RSA,
            X509Digest::SHA384 => X509Oid::SHA384_WITH_RSA,
            X509Digest::SHA512 => X509Oid::SHA512_WITH_RSA,
            X509Digest::PURE => throw new LogicException(),
        };
        // RSA signature algorithms require an explicit NULL parameter (RFC 4055 §5).
        return Asn1::sequence(
            Asn1::objectIdentifier(dotted: $rsa->value),
            Asn1::null(),
        );
    }

    /**
     * Generates a new ML-DSA key from a random 32-byte seed. PHP's OpenSSL
     * extension cannot generate ML-DSA keys directly, so we wrap a CSPRNG
     * seed in RFC 9881 §6 PKCS #8 seed form, from which FIPS 204 derives the
     * full key.
     */
    private function newMlDsaKey(): OpenSSLAsymmetricKey
    {
        $seed = random_bytes(length: 32);
        $key = $this->mlDsaKeyFromSeed(seed: $seed);
        sodium_memzero(string: $seed);
        return $key;
    }

    /**
     * Derives the ML-DSA key for this level from its 32-byte seed (FIPS 204
     * ξ) using PKCS #8 seed form. Deterministic for a given seed; OpenSSL
     * rejects other lengths. Callers are responsible for wiping `$seed`.
     */
    public function mlDsaKeyFromSeed(
        #[SensitiveParameter] string $seed,
    ): OpenSSLAsymmetricKey {
        $oid = $this->mlDsaOid() ?? throw new LogicException(
            message: "A {$this->label()} key has no ML-DSA seed.",
        );
        $seedForm = Asn1::implicit(tagNumber: 0, content: $seed);
        $privateKey = Asn1::octetString(bytes: $seedForm);
        $pkcs8 = Asn1::sequence(
            Asn1::nonNegativeInteger(value: 0),
            Asn1::sequence(Asn1::objectIdentifier(dotted: $oid->value)),
            $privateKey,
        );
        $pem = OpenSslUtils::der2PemPrv(der: $pkcs8);
        $key = openssl_pkey_get_private(private_key: $pem);
        sodium_memzero(string: $seedForm);
        sodium_memzero(string: $privateKey);
        sodium_memzero(string: $pkcs8);
        sodium_memzero(string: $pem);
        return (
            $key
                ?: throw new RuntimeException(
                    message: "OpenSSL could not make a {$this->label()} key.",
                )
        );
    }

    /** @return array<string, int|string> */
    private static function rsa(int $bits): array
    {
        return [
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => $bits,
        ];
    }

    /** @return array<string, int|string> */
    private static function curve(string $name): array
    {
        return [
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => $name,
        ];
    }
}
