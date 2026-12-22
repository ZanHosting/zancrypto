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
 * The keys zancrypto's X.509 makes, signs with and accepts: RSA of three
 * sizes, the P-256, P-384 and P-521 curves, and ML-DSA (FIPS 204) at its
 * three levels. Anything else, Ed25519 and SLH-DSA among them, has no
 * case, so a key of it is unsupported wherever one is read.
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

    /** An ML-DSA public key's length in bytes (FIPS 204 Table 2); null for any other key. */
    public function mlDsaPublicKeyLength(): ?int
    {
        return match ($this) {
            self::ML_DSA_44 => 1312,
            self::ML_DSA_65 => 1952,
            self::ML_DSA_87 => 2592,
            default => null,
        };
    }

    /** The identifier that names an ML-DSA key and its signatures; null for any other key. */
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
     * The digest that matches the key's own strength: SHA-384 from RSA
     * 4096 and P-384 up, which are stronger than SHA-256's 128 bits;
     * PURE for ML-DSA, which has none to choose.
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

    /** Whether this key signs over `$digest`: an ML-DSA key only PURE, an RSA or EC key only a SHA digest. */
    public function signsOver(X509Digest $digest): bool
    {
        return $this->isMlDsa() === ($digest === X509Digest::PURE);
    }

    /**
     * The digest a signature by this key is made over, when `$asked` was
     * asked for (by a profile, a default, or nothing). An ML-DSA key
     * always signs pure, whatever was asked, because a profile's digest
     * applies to every authority it is used with and pure ML-DSA takes no
     * other. An RSA or EC key signs over what was asked, or over its own
     * default when nothing, or PURE, was. A caller that chose a digest
     * explicitly checks it with signsOver() first.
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

    /** A new private key of this type. */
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

    /** The AlgorithmIdentifier of a signature this key makes over `$digest`, DER. */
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
        // RSA's signature algorithms carry an explicit NULL parameter (RFC 4055 §5).
        return Asn1::sequence(
            Asn1::objectIdentifier(dotted: $rsa->value),
            Asn1::null(),
        );
    }

    /**
     * A new ML-DSA key. PHP's OpenSSL extension cannot make one, but
     * OpenSSL opens a private key given as its 32-byte seed alone (RFC
     * 9881 §6, the seed form of PKCS #8), from which FIPS 204 derives the
     * whole key. So the seed is drawn from PHP's CSPRNG and handed to
     * OpenSSL in that form.
     */
    private function newMlDsaKey(): OpenSSLAsymmetricKey
    {
        $seed = random_bytes(length: 32);
        $key = $this->mlDsaKeyFromSeed(seed: $seed);
        sodium_memzero(string: $seed);
        return $key;
    }

    /**
     * The ML-DSA key of this level whose 32-byte seed is `$seed` (FIPS
     * 204's ξ), handed to OpenSSL in the seed form of PKCS #8: the same
     * seed always gives the same key, and OpenSSL refuses a seed of another
     * length. The caller keeps and wipes the seed.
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
