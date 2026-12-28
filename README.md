# zancrypto

`zancrypto` is a PHP library of low-level cryptographic helpers for strict PEM handling, OpenSSL and libsodium key generation and signing, JOSE ECDSA signature conversion, and `SubjectPublicKeyInfo` encoding. It also inspects and signs X.509 certificates and certificate signing requests, and signs certificate revocation lists. Use it when you need direct, standards-compliant primitives for JWT, SAML, WebAuthn, or PKI workflows in PHP, including post-quantum ML-DSA signatures.

## Installation

```sh
composer require zanhosting/zancrypto
```

ZanHosting's PHP libraries are released together under one version number, and libraries that use each other must have the same version. Update them all at once, because Composer can leave a library unchanged when you name only that one:

```sh
composer update "zanhosting/*"
```

Versions follow [Calendar Versioning](https://calver.org) as year, month, and count: `2026.12.0` is the first version of December 2026. Code that works with one version keeps working with every later version of the same year, unless a security fix makes a change unavoidable. Anything marked `@internal` can change in any version.

Requires PHP 8.5 or newer with the extensions `ctype`, `filter`, `json`, `mbstring`, `openssl`, and `sodium`. ML-DSA algorithms require OpenSSL 3.5 or newer.

## Usage

### Ed25519 detached signatures with libsodium

```php
use ZanHosting\ZanCrypto\SodiumUtils;

$keys = SodiumUtils::createKeypair();
$signature = SodiumUtils::signDetached(
    message: 'hello world',
    secretKey: $keys['secret'],
);
$valid = SodiumUtils::verifyDetached(
    signature: $signature,
    message: 'hello world',
    publicKey: $keys['public'],
);
```

### Generating keys and signing with OpenSSL

```php
use ZanHosting\ZanCrypto\OpenSslUtils;
use ZanHosting\ZanCrypto\_enum\Algo;

$keys = OpenSslUtils::createKeypair(algo: Algo::ES256);
$signature = OpenSslUtils::signData(
    data: 'hello world',
    privateKey: $keys['secret'],
    algo: Algo::ES256,
);
$valid = OpenSslUtils::verifyData(
    data: 'hello world',
    signature: $signature,
    publicKey: OpenSslUtils::derToPemPublicKey(der: $keys['public']),
    algo: Algo::ES256,
);
```

### Converting ECDSA signatures between DER and JOSE

```php
use ZanHosting\ZanCrypto\JoseEcdsa;

$joseSig = JoseEcdsa::derToJose(der: $derSignature, expectedSize: 64);
$derSig = JoseEcdsa::joseToDer(raw: $joseSig);
```

### Reading a PEM-encoded X.509 certificate

```php
use ZanHosting\ZanCrypto\Pem;
use ZanHosting\ZanCrypto\x509\X509Certificate;

$block = Pem::single(text: $pemText, labels: ['CERTIFICATE']);
if ($block !== null) {
    $cert = X509Certificate::read(der: $block->der);
}
```

## Main components

- `Pem` and `_dto\PemBlock`: Parse and encode PEM blocks with strict base64 validation.
- `OpenSslUtils`: Generates ES256, ES384, RSA-4096 (`RS256`), and ML-DSA key pairs, converts between DER and PEM encodings, and signs or verifies data with OpenSSL.
- `SodiumUtils`: Generates Ed25519 key pairs (randomly or from a 32-byte seed) and creates or verifies detached Ed25519 signatures.
- `JoseEcdsa`: Converts ECDSA signatures between OpenSSL's DER format and fixed-width JOSE `r || s` format.
- `SubjectPublicKeyInfo`: Wraps P-256, P-384, ML-DSA, and RSA public keys in DER `SubjectPublicKeyInfo` structures.
- `_enum\Algo` and `_enum\AlgoPair`: Algorithm enums for JOSE and COSE (`EdDSA`, `ES256`, `ES384`, `RS256`, `ML_DSA_44`, `ML_DSA_65`, and `ML_DSA_87`) and the composite `ML_DSA_87_ED25519` pair.
- `x509\*`: Reads, inspects, signs, and verifies X.509 certificates and certificate signing requests, and signs certificate revocation lists (`X509Certificate`, `X509SigningRequest`, `X509RevocationList`, `X509PublicKey`, `X509PrivateKey`, `X509Name`, and `X509Extension`).

Cases can be added to this library's enums, such as `Algo` and the `x509` enums, in any version, so a `match` over one needs a `default`.

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).
