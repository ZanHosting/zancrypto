<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto;

use Exception;
use LogicException;
use RuntimeException;
use SensitiveParameter;
use ZanHosting\ZanCrypto\_enum\Algo;
use ZanHosting\ZanCrypto\x509\X509PrivateKey;
use ZanHosting\ZanCrypto\x509\X509PublicKey;
use function base64_decode;
use function base64_encode;
use function chunk_split;
use function openssl_error_string;
use function openssl_pkey_export;
use function openssl_pkey_get_details;
use function openssl_pkey_new;
use function openssl_sign;
use function openssl_verify;
use function preg_replace;
use function sodium_memzero;
use function str_starts_with;
use function strlen;
use function substr;
use const OPENSSL_KEYTYPE_EC;
use const OPENSSL_KEYTYPE_RSA;

final class OpenSslUtils
{
    /** Fixed SPKI DER prefix preceding the 32-byte raw Ed25519 public key (RFC 8410). */
    public const string ED25519_SPKI_PREFIX = "\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";

    /** Encodes a raw 32-byte Ed25519 public key as PEM. */
    public static function ed25519PemPub(string $publicKey): string
    {
        return self::der2PemPub(der: self::ED25519_SPKI_PREFIX . $publicKey);
    }

    /**
     * Fixed SPKI DER prefix preceding the 1,568-byte ML-KEM-1024 encapsulation
     * key (RFC 9935, OID `2.16.840.1.101.3.4.4.3`), matching OpenSSL 3.5 output.
     */
    public const string ML_KEM_1024_SPKI_PREFIX = "\x30\x82\x06\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x03\x03\x82\x06\x21\x00";

    /** Encodes a raw 1,568-byte ML-KEM-1024 encapsulation key (FIPS 203) as PEM. */
    public static function mlKem1024PemPub(string $encapsulationKey): string
    {
        return self::der2PemPub(
            der: self::ML_KEM_1024_SPKI_PREFIX . $encapsulationKey,
        );
    }

    /** Extracts the raw 32-byte Ed25519 key from SPKI DER, or returns null if it is not an Ed25519 key. */
    public static function ed25519FromDer(string $der): ?string
    {
        $isEd25519 =
            strlen(string: $der) === 44
            && str_starts_with(
                haystack: $der,
                needle: self::ED25519_SPKI_PREFIX,
            );
        return $isEd25519 ? substr(string: $der, offset: 12) : null;
    }

    public static function der2PemCertificate(string $der): string
    {
        return self::der2Pem(der: $der, type: 'CERTIFICATE', isRawBytes: true);
    }

    public static function der2PemPub(
        string $der,
        bool $isRawBytes = true,
    ): string {
        return self::der2Pem(
            der: $der,
            type: 'PUBLIC KEY',
            isRawBytes: $isRawBytes,
        );
    }

    /**
     * Encodes DER bytes (or base64 when `$isRawBytes` is false) as a PEM block
     * labeled `$type`. When `$wipesCopies` is true (used for private keys),
     * intermediate base64 buffers created here are zeroed before returning;
     * callers remain responsible for wiping the input DER and returned PEM.
     */
    private static function der2Pem(
        #[SensitiveParameter] string $der,
        string $type,
        bool $isRawBytes,
        bool $wipesCopies = false,
    ): string {
        $base64 = $isRawBytes ? base64_encode(string: $der) : $der;
        $body = chunk_split(
            string: $base64,
            length: 64,
            separator: "\n",
        );
        // Terminate every line including the last (RFC 7468) so blocks concatenate cleanly into chains.
        $pem = "-----BEGIN {$type}-----\n{$body}-----END {$type}-----\n";
        if ($wipesCopies) {
            sodium_memzero(string: $body);
            // Caller-supplied base64 cannot be wiped here; only the caller can clear it.
            if ($isRawBytes) {
                sodium_memzero(string: $base64);
            }
        }
        return $pem;
    }

    /**
     * @param Algo $algo
     * @param bool $returnDerBytes Whether to return wrapped PEM or raw DER
     * bytes.
     *
     * @return array The secret and public keys
     * ```
     * $keys = [
     *      'secret' => string,
     *      'public' => string,
     *  ];
     * ```
     * @throws Exception
     */
    public static function createKeypair(
        Algo $algo,
        bool $returnDerBytes = true,
    ): array {
        $config = match ($algo) {
            Algo::ES256 => [
                'private_key_type' => OPENSSL_KEYTYPE_EC,
                'curve_name' => 'prime256v1',
            ],
            Algo::ES384 => [
                'private_key_type' => OPENSSL_KEYTYPE_EC,
                'curve_name' => 'secp384r1',
            ],
            // Use RSA-4096 so newly generated classical keys stay strong.
            Algo::RS256 => [
                'private_key_bits' => 4096,
                'private_key_type' => OPENSSL_KEYTYPE_RSA,
            ],
            Algo::ML_DSA_44, Algo::ML_DSA_65, Algo::ML_DSA_87 => null,
            default => throw new Exception(
                message: 'Unsupported createKeypairOpenssl() algorithm',
            ),
        };

        if ($config === null) {
            return self::mlDsaKeypair(algo: $algo);
        }
        // Create keypair
        $resource =
            openssl_pkey_new(
                options: $config,
            );
        if ($resource === false) {
            throw new RuntimeException(
                message: 'Failed to create openssl key resource: ' . self::getErrorStack(),
            );
        }

        // Export Private Key to $secretKeyPem
        $exportResult = openssl_pkey_export(
            key: $resource,
            output: $secretKeyPem,
        );
        if ($exportResult === false) {
            throw new RuntimeException(
                message: 'Failed to create openssl secret key: ' . self::getErrorStack(),
            );
        }

        // Extract Public Key string from the same resource
        $details =
            openssl_pkey_get_details(
                key: $resource,
            );
        if ($details === false) {
            throw new RuntimeException(
                message: 'Failed to create openssl details array: ' . self::getErrorStack(),
            );
        }

        if (!$returnDerBytes) {
            return [
                'secret' => $secretKeyPem,
                'public' => $details['key'],
            ];
        }

        $secretDer = self::pem2Der(pem: $secretKeyPem);
        sodium_memzero(string: $secretKeyPem);
        return [
            'secret' => $secretDer,
            'public' => self::pem2Der(
                pem: $details['key'],
            ),
        ];
    }

    /**
     * Generates an ML-DSA key pair via X509KeyType (since PHP's OpenSSL
     * extension cannot generate ML-DSA directly): returns the private key as
     * seed-form PKCS #8 DER (RFC 9881 §6, matching RFC 9964's `priv`) and the
     * raw public key (matching a JWK's `pub`).
     *
     * @return array{secret: string, public: string}
     */
    private static function mlDsaKeypair(Algo $algo): array
    {
        $type = $algo->mlDsaKeyType() ?? throw new LogicException(
            message: "{$algo->name} is no ML-DSA algorithm.",
        );
        $privateKey = $type->newPrivateKey();
        $public = X509PublicKey::of(privateKey: $privateKey)->keyOctets;
        if (strlen(string: $public) !== $algo->mlDsaPublicKeyLength()) {
            throw new RuntimeException(
                message: "OpenSSL gave a {$algo->name} public key of the wrong length.",
            );
        }
        return [
            'secret' => X509PrivateKey::der(privateKey: $privateKey),
            'public' => $public,
        ];
    }

    public static function getErrorStack(): string
    {
        $errs = '';
        $i = 0;
        while ($e = openssl_error_string()) {
            $i++;
            $errs .= " Error #{$i}: $e";
        }
        if ($i === 0) {
            return 'No OpenSSL errors';
        }
        return $errs;
    }

    public static function pem2Der(string $pem): string
    {
        // Remove header and footer
        $body = preg_replace(
            pattern: '/-----.*?-----/',
            replacement: '',
            subject: $pem,
        );

        // Remove newlines
        $body = preg_replace(
            pattern: '/\s+/',
            replacement: '',
            subject: $body,
        );

        // Decode body
        $der = base64_decode(
            string: $body,
            strict: true,
        );
        if ($der === false) {
            throw new RuntimeException(
                message: 'Failed to decode pem',
            );
        }

        return $der;
    }

    public static function signData(
        string $data,
        #[SensitiveParameter] string $secret,
        Algo $algo,
        bool $secretIsDerBytes = true,
    ): string {
        $privateKey = $secretIsDerBytes
            ? self::der2PemPrv(der: $secret)
            : $secret;
        try {
            $success = openssl_sign(
                data: $data,
                signature: $signature,
                private_key: $privateKey,
                algorithm: $algo->opensslDigest(),
            );
        } finally {
            // The PEM made here is wiped; a PEM that was given is the caller's.
            if ($secretIsDerBytes) {
                sodium_memzero(string: $privateKey);
            }
        }
        if (!$success) {
            throw new RuntimeException(
                message: 'OpenSSL signing failed: ' . self::getErrorStack(),
            );
        }

        return $signature;
    }

    public static function der2PemPrv(
        #[SensitiveParameter] string $der,
        bool $isRawBytes = true,
    ): string {
        return self::der2Pem(
            der: $der,
            type: 'PRIVATE KEY',
            isRawBytes: $isRawBytes,
            wipesCopies: true,
        );
    }

    /**
     * @return bool True when the signature is valid
     */
    public static function verifyData(
        string $data,
        string $signature,
        string $publicKey,
        Algo $algo,
    ): bool {
        if (!str_starts_with(haystack: $publicKey, needle: '-----BEGIN')) {
            return false;
        }
        return (
            openssl_verify(
                data: $data,
                signature: $signature,
                public_key: $publicKey,
                algorithm: $algo->opensslDigest(),
            ) === 1
        );
    }
}
