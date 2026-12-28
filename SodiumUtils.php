<?php

declare(strict_types=1);

namespace ZanHosting\ZanCrypto;

use SensitiveParameter;
use SodiumException;
use function sodium_crypto_sign_detached;
use function sodium_crypto_sign_keypair;
use function sodium_crypto_sign_publickey;
use function sodium_crypto_sign_secretkey;
use function sodium_crypto_sign_seed_keypair;
use function sodium_crypto_sign_verify_detached;
use function sodium_memzero;
use function strlen;
use const SODIUM_CRYPTO_SIGN_BYTES;
use const SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES;
use const SODIUM_CRYPTO_SIGN_SECRETKEYBYTES;
use const SODIUM_CRYPTO_SIGN_SEEDBYTES;

final class SodiumUtils
{
    /**
     * @return array The secret and public keys
     *  ```
     *  $keys = [
     *       'secret' => string,
     *       'public' => string,
     *   ];
     *  ```
     * @throws SodiumException
     */
    public static function createKeypair(): array
    {
        $keypair = sodium_crypto_sign_keypair();
        return [
            'secret' => sodium_crypto_sign_secretkey($keypair),
            'public' => sodium_crypto_sign_publickey($keypair),
        ];
    }

    /** @throws SodiumException If the secret key is not the required Ed25519 secret key length. */
    public static function signDetached(
        string $message,
        #[SensitiveParameter] string $secretKey,
    ): string {
        if (strlen($secretKey) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new SodiumException('An Ed25519 secret key is '
                . SODIUM_CRYPTO_SIGN_SECRETKEYBYTES
                . ' bytes.');
        }
        return sodium_crypto_sign_detached(
            message: $message,
            secret_key: $secretKey,
        );
    }

    /**
     * Derives an Ed25519 key pair from a seed, as createKeypair() returns one.
     *
     * @return array{secret: non-empty-string, public: non-empty-string}
     * @throws SodiumException If the seed is not the required Ed25519 seed length.
     */
    public static function keypairFromSeed(
        #[SensitiveParameter] string $seed,
    ): array {
        if (strlen($seed) !== SODIUM_CRYPTO_SIGN_SEEDBYTES) {
            throw new SodiumException('An Ed25519 seed is '
                . SODIUM_CRYPTO_SIGN_SEEDBYTES
                . ' bytes.');
        }
        $keypair = sodium_crypto_sign_seed_keypair($seed);
        $keys = [
            'secret' => sodium_crypto_sign_secretkey($keypair),
            'public' => sodium_crypto_sign_publickey($keypair),
        ];
        sodium_memzero($keypair);
        return $keys;
    }

    /**
     * Verify an Ed25519 detached signature.
     * A signature or public key of the wrong length returns false instead
     * of throwing, so callers can fail closed without an exception path.
     */
    public static function verifyDetached(
        string $signature,
        string $message,
        string $publicKey,
    ): bool {
        if (
            strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES
            || strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
        ) {
            return false;
        }
        return sodium_crypto_sign_verify_detached(
            signature: $signature,
            message: $message,
            public_key: $publicKey,
        );
    }
}
