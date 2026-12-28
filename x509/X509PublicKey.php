<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto\x509;

use OpenSSLAsymmetricKey;
use RuntimeException;
use ZanHosting\ZanCrypto\_enum\Asn1Type;
use ZanHosting\ZanCrypto\Asn1Element;
use ZanHosting\ZanCrypto\OpenSslUtils;
use ZanHosting\ZanCrypto\x509\_enum\X509Digest;
use ZanHosting\ZanCrypto\x509\_enum\X509KeyType;
use ZanHosting\ZanCrypto\x509\_enum\X509Oid;
use function count;
use function ltrim;
use function openssl_pkey_get_details;
use function openssl_pkey_get_public;
use function openssl_sign;
use function openssl_verify;
use function ord;
use function random_bytes;
use function sha1;
use function strlen;
use const OPENSSL_ALGO_SHA256;

/**
 * X.509 SubjectPublicKeyInfo public key with its resolved `X509KeyType` when
 * supported by zancrypto. Unsupported key types (such as Ed25519 or SLH-DSA)
 * still parse with `$type === null` so callers can reject them explicitly;
 * keys OpenSSL cannot load (such as an off-curve EC point) fail to parse.
 */
final readonly class X509PublicKey
{
    private function __construct(
        /** Null if the key type is unsupported. */
        public ?X509KeyType $type,
        /** DER-encoded SubjectPublicKeyInfo. */ public string $der,
        /** OpenSSL public key handle for signature verification. */
        public OpenSSLAsymmetricKey $opensslKey,
        /**
         * Raw `subjectPublicKey` bitstring bytes (hashed for key identifiers,
         * and equal to the raw public key used in JOSE, COSE, and signed notes
         * for ML-DSA).
         */
        public string $keyOctets,
    ) {}

    /** Extracts the public half of an OpenSSL private key. */
    public static function of(OpenSSLAsymmetricKey $privateKey): self
    {
        $details = openssl_pkey_get_details(key: $privateKey)
        ?: throw new RuntimeException(
            message: 'OpenSSL could not read the key.',
        );
        $spki = Asn1Element::read(
            der: OpenSslUtils::pemToDer(
                pem: $details['key'],
            ),
        );
        return (
            ($spki === null ? null : self::read(spki: $spki))
                ?? throw new RuntimeException(
                    message: 'OpenSSL gave a public key that does not read back.',
                )
        );
    }

    /**
     * Parses a SubjectPublicKeyInfo element, or returns null if malformed or rejected by OpenSSL.
     *
     * @internal
     */
    public static function read(Asn1Element $spki): ?self
    {
        $parts = $spki->is(type: Asn1Type::SEQUENCE) ? $spki->children() : null;
        $twoParts = $parts !== null && count(value: $parts) === 2;
        $algorithm = $twoParts && $parts[0]->is(type: Asn1Type::SEQUENCE)
            ? $parts[0]->children()
            : null;
        $keyOctets = $twoParts ? $parts[1]->bitStringOctets() : null;
        $oid = ($algorithm ?? [])[0] ?? null;
        $oid = $oid?->objectIdentifier();
        if ($algorithm === null || $keyOctets === null || $oid === null) {
            return null;
        }
        $opensslKey = openssl_pkey_get_public(
            public_key: OpenSslUtils::derToPemPublicKey(der: $spki->encoded),
        );
        if ($opensslKey === false) {
            return null;
        }
        $type = match ($oid) {
            X509Oid::RSA_ENCRYPTION->value => self::rsaType(
                algorithm: $algorithm,
                keyOctets: $keyOctets,
            ),
            X509Oid::EC_PUBLIC_KEY->value => self::curveType(
                algorithm: $algorithm,
                keyOctets: $keyOctets,
            ),
            X509Oid::ML_DSA_44->value, X509Oid::ML_DSA_65->value, X509Oid::ML_DSA_87->value => self::mlDsaType(
                algorithm: $algorithm,
                keyOctets: $keyOctets,
            ),
            default => null,
        };
        return new self(
            type: $type,
            der: $spki->encoded,
            opensslKey: $opensslKey,
            keyOctets: $keyOctets,
        );
    }

    /**
     * Returns true if `$privateKey` matches this public key (same derived
     * SPKI DER and a test signature verifies), catching mismatched key pairs.
     */
    public function pairsWith(OpenSSLAsymmetricKey $privateKey): bool
    {
        if (self::of(privateKey: $privateKey)->der !== $this->der) {
            return false;
        }
        $probe = random_bytes(length: 32);
        $signature = '';
        // ML-DSA signs without a separate digest; all other supported keys use SHA-256.
        $algorithm = $this->type?->isMlDsa() === true
            ? X509Digest::PURE->opensslAlgorithm()
            : OPENSSL_ALGO_SHA256;
        $signed = openssl_sign(
            data: $probe,
            signature: $signature,
            private_key: $privateKey,
            algorithm: $algorithm,
        );
        return (
            $signed
                && openssl_verify(
                    data: $probe,
                    signature: $signature,
                    public_key: OpenSslUtils::derToPemPublicKey(der: $this->der),
                    algorithm: $algorithm,
                ) === 1
        );
    }

    /** Computes the RFC 5280 §4.2.1.2 key identifier (SHA-1 of the `subjectPublicKey` bytes). */
    public function keyIdentifier(): string
    {
        return sha1(string: $this->keyOctets, binary: true);
    }

    /** @param list<Asn1Element> $algorithm */
    private static function rsaType(
        array $algorithm,
        string $keyOctets,
    ): ?X509KeyType {
        $nullParameters =
            count(value: $algorithm) === 2
            && $algorithm[1]->isNull();
        $rsaKey = Asn1Element::read(der: $keyOctets);
        $numbers = $rsaKey?->is(type: Asn1Type::SEQUENCE)
            ? $rsaKey->children()
            : null;
        $twoNumbers = $numbers !== null && count(value: $numbers) === 2;
        $modulus = $twoNumbers ? $numbers[0]->integerBytes() : null;
        $exponent = $twoNumbers ? $numbers[1]->integerBytes() : null;
        if (!$nullParameters || $modulus === null || $exponent === null) {
            return null;
        }
        $modulus = ltrim(string: $modulus, characters: "\x00");
        $bits = strlen(string: $modulus) * 8;
        for ($top = ord(character: $modulus[0] ?? "\x00"); $bits > 0 && ($top & 0x80) === 0; $top <<= 1) {
            $bits--;
        }
        return match ($bits) {
            2048 => X509KeyType::RSA_2048,
            3072 => X509KeyType::RSA_3072,
            4096 => X509KeyType::RSA_4096,
            default => null,
        };
    }

    /** @param list<Asn1Element> $algorithm */
    private static function curveType(
        array $algorithm,
        string $keyOctets,
    ): ?X509KeyType {
        $curve = count(value: $algorithm) === 2
            ? $algorithm[1]->objectIdentifier()
            : null;
        // An uncompressed point: 0x04, then both coordinates.
        $type = match ($curve) {
            X509Oid::CURVE_P256->value => strlen(string: $keyOctets) === 65
                ? X509KeyType::EC_P256
                : null,
            X509Oid::CURVE_P384->value => strlen(string: $keyOctets) === 97
                ? X509KeyType::EC_P384
                : null,
            X509Oid::CURVE_P521->value => strlen(string: $keyOctets) === 133
                ? X509KeyType::EC_P521
                : null,
            default => null,
        };
        return $type !== null && $keyOctets[0] === "\x04" ? $type : null;
    }

    /**
     * An ML-DSA key: its identifier with no parameters, and the public key
     * of its level's length (FIPS 204 Table 2; RFC 9881 §4).
     *
     * @param list<Asn1Element> $algorithm
     */
    private static function mlDsaType(
        array $algorithm,
        string $keyOctets,
    ): ?X509KeyType {
        $type = match ($algorithm[0]->objectIdentifier()) {
            X509Oid::ML_DSA_44->value => X509KeyType::ML_DSA_44,
            X509Oid::ML_DSA_65->value => X509KeyType::ML_DSA_65,
            X509Oid::ML_DSA_87->value => X509KeyType::ML_DSA_87,
            default => null,
        };
        return count(value: $algorithm) === 1
        && strlen(string: $keyOctets) === $type?->mlDsaPublicKeyLength()
            ? $type
            : null;
    }
}
