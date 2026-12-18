<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Public and private keys

The scanner reads PEM, binary DER, OpenSSH and OpenPGP keys, including [embedded material](README.md#embedded-material). It links keys to known algorithms. Reports can contain a public key's DER `SubjectPublicKeyInfo`. Private key bytes are omitted.

- **SSH:** RFC 4716 `SSH2 PUBLIC KEY` blocks and OpenSSH lines, including `authorized_keys` options. Escaped quotes in options or empty SSH2 header values can prevent detection. Comments, commands and options are omitted. For OpenSSH certificates, `additionalContext` distinguishes the certified key from the signing CA key.
- **OpenPGP:** ASCII-armored blocks and binary key rings. Each primary key and subkey has its own component.

RSA and RSA-PSS sizes come from the modulus. DSA size comes from `p` and is absent without parameters. Explicit EC parameters yield a named curve when the curve, generator and order match. Otherwise the report lists `EC` without a curve.

## Encrypted keys

The scanner records the format and location without decrypting the key. The algorithm can be absent. `securedBy` describes the protection:

| Format | Protection |
| --- | --- |
| PKCS#8 | PBES2, PBES1 or PKCS#12 scheme, with dependencies on the key derivation function (KDF) and cipher |
| Legacy PEM | Cipher in `DEK-Info` |
| OpenSSH | Cipher and, for `bcrypt`, a separate dependency on `bcrypt_pbkdf` with the round count |
| OpenPGP | Cipher and a direct dependency on the key's KDF, including string-to-key parameters |

For example, an Ed25519 OpenSSH key encrypted with `aes256-ctr` and 16 rounds links to `Ed25519` as its algorithm, `AES-256-CTR` in `securedBy` and `bcrypt_pbkdf-16` in its dependencies.
