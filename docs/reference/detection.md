<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Detection in files

These detectors apply to [directory and image scans](../scanning.md#directories-and-images).

## Certificates and keys

Each X.509 certificate links to its subject key, signature algorithm and [verified issuers](#certificate-issuers-and-trust). Copies share one component with an [occurrence](reports.md#evidence-and-relationships) per location, unless their [OpenSSL trust settings](#openssl-trust-settings) differ. Reports can include a public key's DER `SubjectPublicKeyInfo`. Private key bytes are omitted.

| Input | What appears in the report |
| --- | --- |
| PKCS#7 (DER, BER or PEM labeled `PKCS7`, `CMS` or `CERTIFICATE`) | Each distinct certificate in the bundle and any [CMS signatures](#cms-signatures) |
| Windows PE32 and PE32+ images | Embedded certificates, [Authenticode signatures](#authenticode-signatures) and PE file digest algorithms |
| PKCS#10 (DER or PEM labeled `CERTIFICATE REQUEST` or `NEW CERTIFICATE REQUEST`) | Requester's public key with `PKCS#10 request` in `additionalContext` |
| PEM, binary DER and OpenSSH keys | Key and known algorithm. Encrypted keys retain their format and location. |
| RFC 4716 and OpenSSH public keys | Public keys without comments, commands or options. For OpenSSH certificates, `additionalContext` distinguishes the certified key from the signing CA key. |
| OpenPGP armored blocks and binary key rings | A separate component for each primary key and subkey |
| [JSON Web Keys](#json-web-keys) and JWK Sets | Public, private and secret keys, plus certificates in `x5c` |
| WireGuard configuration | X25519 interface private keys and peer public keys, plus each preshared key as a separate 256-bit symmetric key |

Escaped quotes in `authorized_keys` options or empty SSH2 header values can prevent detection.

**Binary DER keys.** In addition to PKCS#8 private keys and `SubjectPublicKeyInfo` public keys, the scanner recognizes PKCS#1 RSA public and private keys and SEC1 EC private keys. Each file must contain one complete key. Standalone SEC1 keys must include named or explicit curve parameters. To distinguish unlabeled PKCS#1 keys from other integer sequences, the scanner requires a modulus of at least 512 bits and limits the exponent of a standalone public key to 256 bits.

**WireGuard.** After blank lines and comments, the file must start with `[Interface]` or `[Peer]` and contain only those sections. The scanner checks files of any name. It reads `PrivateKey` in `[Interface]` and `PublicKey` and `PresharedKey` in each `[Peer]`. It follows the [WireGuard configuration syntax](https://git.zx2c4.com/wireguard-tools/tree/src/config.c) for case, whitespace and `#` comments. Each key must use canonical, padded base64 and decode to exactly 32 bytes. Malformed keys are skipped individually.

Each key points to its assignment. The report omits private and preshared values. If a peer's public key repeats either value in the same configuration, the report also omits that peer's value and fingerprint. Other peer public keys include their DER `SubjectPublicKeyInfo`.

**Embedded material.** The scanner reads indented PEM in YAML and strings with escaped line breaks or JSON escapes. Evidence points to the original `BEGIN` marker.

**Kubernetes.** The scanner decodes one layer of base64 in `Secret.data` and `ConfigMap.binaryData`, both in standalone resources and in YAML or JSON lists. It also decodes the kubeconfig fields `certificate-authority-data`, `client-certificate-data` and `client-key-data`. Keys, certificates, CMS and OpenPGP signatures and stores point to the start of the encoded value. Credential rules still check other fields on the same line.

In a `List`, each Secret or ConfigMap needs `apiVersion: v1` and `kind`. In `SecretList` and `ConfigMapList`, items can omit both fields. If Fabric8 cannot parse a list, the scanner skips that list and continues with the next document.

**Fingerprints.** The certificate component name hashes the full DER certificate with SHA-256, together with any [OpenSSL trust settings](#openssl-trust-settings). The CycloneDX 1.7 `fingerprint` covers only `TBSCertificate`, excluding the signature. Public key fingerprints cover DER `SubjectPublicKeyInfo`. Version 1.7 also records the serial number and available constraints, usages, alternative names and key identifiers.

**Key sizes.** RSA and RSA-PSS use the modulus. DSA uses `p` when present. Explicit EC parameters yield a named curve when the curve, generator and order match. Otherwise the report lists `EC`. RSA signature lengths reveal the issuer's modulus length in octets. An ECDSA signature alone cannot identify the curve.

### JSON Web Keys

The scanner reads [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) keys written as JSON objects at any depth: alone, in a `keys` set, in a nested setting, on each line of JSON Lines, or as JSON inside YAML, source code or a Kubernetes `Secret`. Keys in YAML block style or inside an escaped JSON string are not detected. An object is a key only if its `kty` is a string, its member names are unique and its key members validate:

| `kty` | Supported | Checks |
| --- | --- | --- |
| `RSA` | Public keys up to 8,192 bits and private keys with `d`, optionally with `p`, `q`, `dp`, `dq` and `qi` | Odd modulus without small factors, and an odd exponent of at most 64 bits. `d` must invert `e`. With two primes, the CRT members must match. With `oth`, only `d` is checked. |
| `EC` | `P-256`, `P-384`, `P-521` and `secp256k1` | Full-length coordinates on the curve, and `d` must produce them |
| `OKP` | `Ed25519`, `Ed448`, `X25519` and `X448` | Lengths and points. `d` must produce `x`. |
| `AKP` | `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, named by the required `alg` ([RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)) | Length of `pub`. `priv` must be the 32-byte seed that produces it. |
| `oct` | Secret keys | A nonempty `k` |

Each valid key has one occurrence at its opening brace. A public key reports its DER `SubjectPublicKeyInfo`. Private and secret keys report format `JWK`, no value and, for `oct`, the size of `k`. Unreadable members, unsupported types and invalid keys are skipped without hiding their siblings. Credential rules skip the characters of private keys, secret keys and `x5c` entries, but still match the rest of the line, such as a `client_secret` beside a `jwks` member.

A matching `alg` refines the algorithm, for example `ES256` to `ECDSA-secp256r1-SHA-256` and `A128KW` on a 128-bit key to `AES-128-WRAP`. Without `alg`, `use` or `key_ops` distinguish an `ECDSA` key from an `ECDH` key. If these members are missing or conflict, the report lists `EC-<curve>`. An RSA key without `alg` stays `RSA`. An `AKP` key without `alg` is skipped.

`A128GCMKW`, `A192GCMKW` and `A256GCMKW` identify AES-GCM key wrapping. The key size must match. Both `use` and `key_ops` are optional. If supplied, `use` must be `enc` and `key_ops` must be a nonempty array containing `wrapKey`, `unwrapKey` or both, with no duplicates.

For these wrapping keys, a size mismatch, a conflicting operation or an invalid usage field (including `null`) leaves the key's size, format and evidence in the report without an `algorithmRef`. The same applies to `dir`, which leaves the content cipher unspecified, and unsupported algorithms such as `A128CBC-HS256`.

`A128GCM` and `A128GCMKW` both appear as `AES-128-GCM`. Follow each key's `algorithmRef` to distinguish content encryption (`block-cipher`) from key wrapping. CycloneDX 1.7 reports wrapping as `key-wrap`, which the [quantum readiness policy](../evaluation.md#quantum-readiness) classifies as `na`. Version 1.6 reports it as `other`, so the policy returns `unknown` and fails the check.

In a JWK Set, each RSA-OAEP key points to its own variant through `algorithmRef`. For example, on 2048-bit keys, `RSA-OAEP` maps to `RSA-OAEP-SHA-1-MGF1-2048` and `RSA-OAEP-256` maps to `RSA-OAEP-SHA-256-MGF1-2048`. The `RSA-OAEP-384` and `RSA-OAEP-512` variants use SHA-384 and SHA-512 respectively. Follow the [dependency references](reports.md#evidence-and-relationships) to find the digest used by each `MGF1` component.

Each `x5c` entry is decoded as base64 DER. It is reported like any other certificate, including [issuer links](#certificate-issuers-and-trust), with `JWK x5c` in `additionalContext` and without trust. The key depends on the first certificate only if that certificate holds the same public key. The scanner never fetches `x5u` and does not report `kid`, `x5t` or `x5t#S256`, which identify the certificate rather than the key.

## CMS signatures

For each readable top-level `SignerInfo` in [CMS `SignedData`](https://www.rfc-editor.org/rfc/rfc5652#section-5.3), the scanner reports a `signature` and a `digest`. Each points to its declared algorithm and source location. Copies of the same DER-encoded `SignerInfo` share components. A certificate-only bundle produces no signature or digest material.

The signature records `cbomkit:signerIssuer` and `cbomkit:signerSerialNumber`, or `cbomkit:signerSubjectKeyIdentifier`. Serial numbers and key identifiers use hexadecimal. If the identifier matches exactly one certificate component anywhere in the scan, the signature links to it and can use its subject key's curve or size. The signature depends on its algorithm, digest and any matched certificate. CycloneDX 1.7 also labels these links `algorithm`, `digest` and `signer`.

When a signer's unsigned attributes include an [RFC 3161 signature time stamp](https://www.rfc-editor.org/rfc/rfc3161#appendix-A), the signature links to a `token`. CycloneDX 1.7 labels this link `timestamp`. The token links to two components:

- The **message imprint** is a `digest` of the document signature bytes. It has its own hash algorithm.
- The **time-stamp authority's signature** covers the token's `TSTInfo`. It links to its own content digest and to the authority's certificate when the signer identifier matches uniquely.

The scanner needs neither detached content nor an embedded certificate. It does not verify signatures, time stamps or message imprints. It omits signed content, token bytes, digest values and signature bytes from the report.

For each CMS container, the scanner examines up to 256 top-level signers and, across those signers, up to 256 unsigned attributes and 256 signature time-stamp values. It warns if a limit is exceeded. Unreadable entries count toward the limits and are skipped individually. The scanner stops at the authority's signature without following its unsigned attributes.

## Authenticode signatures

The scanner reads the [certificate table](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-attribute-certificate-table-image-only) in Windows PE32 and PE32+ files, regardless of extension. It looks for PKCS#7 `SignedData` entries that declare PE image data in `SpcIndirectDataContent`. It also reads signatures nested directly in a signer's `SPC_NESTED_SIGNATURE` unsigned attribute.

Each signature uses the [CMS signer and certificate matching rules](#cms-signatures). Two `digest` components can use the same algorithm:

- **Authenticode PE file digest** comes from `DigestInfo` in `SpcIndirectDataContent`. Signers of the same indirect data share this declaration.
- **Authenticode CMS content digest** comes from `SignerInfo` and covers the indirect data. Nested signatures have their own signer and digest links.

The scanner recognizes both the standard and Microsoft (`1.3.6.1.4.1.311.3.3.1`) RFC 3161 time-stamp attributes. It skips legacy PKCS#9 countersignatures. It does not recompute the PE file digest or verify signatures or time stamps. The report omits the signed content, digest values and signature bytes.

The [file size limit](../scanning.md#file-size-limit) applies to the entire PE file. The scanner examines up to 256 `WIN_CERTIFICATE` entries and 256 nested signature values. The CMS limits above apply across all entries and nested signatures in one file. Malformed entries count toward these limits. If a broken length prevents locating the next entry, the scanner stops reading the table and keeps earlier findings.

## JAR signatures

In an unpacked JAR, a [signature file](https://docs.oracle.com/en/java/javase/21/docs/specs/jar/jar.html#signature-file) and its CMS signature block share a base name. For example, `META-INF/SIGNER.EC` contains the signature over `META-INF/SIGNER.SF`. A `SHA-256-Digest-Manifest` header in `SIGNER.SF` declares a SHA-256 digest of `MANIFEST.MF`.

Each top-level signature in the block links to a separate `digest` for each recognized whole-manifest hash algorithm. The evidence points to the header line in the `.SF` file. The CMS content digest and the manifest digest stay separate even if both use SHA-256.

The scanner pairs files directly in the same `META-INF` directory, ignoring case in the base name and extensions. An unmatched `.SF` file or multiple matching `.SF` files contribute no digests. A readable `.RSA`, `.DSA` or `.EC` block still reports its CMS signatures.

The scanner reads up to 256 lines of the main section starting with `Signature-Version: 1.0`, counting continuation lines. It warns if the section exceeds that limit. It skips malformed or unsupported digests, `*-Digest-Manifest-Main-Attributes` and individual entry digests. It does not retain digest values or verify the manifest or signature.

## OpenPGP signatures

The scanner reads binary and ASCII-armored detached signatures, clear-signed text and inline signed messages. Each [document signature packet](https://www.rfc-editor.org/rfc/rfc9580#section-5.2) contributes a `signature` and a `digest`. For example, an Ed25519 signature can declare SHA-256 as its document hash. One-pass headers, key certifications and subkey bindings contribute no document signatures.

Copies of the same signature packet body share components, with evidence for each location. For clear-signed text, the evidence points to `-----BEGIN PGP SIGNATURE-----`. The scanner reads the hash algorithm from the signature packet. The detached document and signer key can both be absent.

The signature records `cbomkit:signerKeyId` and `cbomkit:signerFingerprint` in hexadecimal when present. The scanner matches the OpenPGP fingerprint of a primary key or subkey anywhere in the scan. It uses the 64-bit key ID only when the signature has no fingerprint. Missing, conflicting or ambiguous identifiers leave the signature unlinked. CycloneDX 1.6 and 1.7 include dependencies on the signature algorithm, digest and any matched key. Version 1.7 also labels these links `algorithm`, `digest` and `signer`.

The scanner examines up to 256 message and signature packets per input, including malformed packets. It reads one layer of compression with a total limit of 4 MiB of decompressed data and skips signature bodies over 256 KiB. If a packet is malformed, the scanner keeps earlier signatures and continues when it can locate the next packet or armor block.

The scanner does not decrypt messages or verify signatures. The signature report omits signed content, user IDs, digest values and signature bytes.

## RPM and Debian repository signatures

Both formats use the [OpenPGP signer matching rules](#openpgp-signatures). The scanner reports the algorithms and issuer identifiers declared in each signature packet. It does not verify packages or repository metadata.

**RPM packages.** The scanner recognizes the RPM lead regardless of file name. It reads binary signatures in the [v4 `RSA` and `DSA` tags](https://rpm.org/docs/latest/manual/format_v4.html#signature) and the base64 signature array in the [v6 `OPENPGP` tag](https://rpm.org/docs/latest/manual/format_v6.html#signature). For example, a `DSA` tag can contain an ECDSA signature. Evidence points to the package and identifies the `RPM header signature` and `RPM header digest`. A compatibility copy of the same packet adds no extra occurrence.

The [file size limit](../scanning.md#file-size-limit) applies to the entire package. The scanner accepts up to 32 index entries in the signature header and examines up to 256 signature values across all supported tags, counting malformed values and copies. Each value must contain one binary signature packet with a body of at most 256 KiB. The scanner skips unreadable entries when it can locate the next value. It ignores standalone checksums, legacy signatures over the header and payload, and per-file IMA and fsverity signatures. It does not open the payload.

**Debian repositories.** `InRelease` contains clear-signed release metadata. `Release.gpg` contains detached signatures and can be scanned without `Release`. Evidence points to the signature block in armored files or to the whole file for binary signatures. The reported digest algorithm comes from the signature packet, independently of the package index checksums listed in the release metadata.

## Container image signatures

A signature over a container image is stored beside the image in its [OCI layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md), outside the image filesystem. A layout is a directory with `oci-layout` and `index.json` files. The scanner reads these local formats:

| Format | How it is found | Declared algorithms |
| --- | --- | --- |
| Notation, JWS envelope | Referrer with artifact type `application/vnd.cncf.notary.signature` | `PS256`, `PS384`, `PS512`, `ES256`, `ES384` or `ES512` |
| Notation, COSE envelope | The same referrer, with an `application/cose` layer | The corresponding COSE algorithm IDs |
| cosign signature manifest | Layers of type `application/vnd.dev.cosign.simplesigning.v1+json` | None |
| Sigstore bundle with a message signature | Referrer with an `application/vnd.dev.sigstore.bundle` artifact type | The message digest algorithm only |
| Sigstore bundle with a DSSE envelope | The same referrer, with predicate `https://sigstore.dev/cosign/sign/v1` | None |

**What the report contains.** Each signature links to the certificate the envelope carries for its signer, which is reported with its chain and separately from the certificate's own signature. Evidence points to the file in the layout that holds the signature: the envelope or bundle, or for cosign the signature manifest. `additionalContext` names the format. A Sigstore bundle's key ID and public key hint appear as `cbomkit:signerKeyId` and `cbomkit:signerPublicKeyHint`.

The algorithm and hash are reported only when the envelope declares them. A `sha256:` descriptor identifies an OCI object and says nothing about the signature hash. The scanner does not verify signatures, certificate chains, time stamps or transparency log entries, so a reported signature may be invalid or may not cover the image it is attached to. Signed payloads, digest values and signature bytes are omitted.

**Which image a signature belongs to.** A referrer names it in `subject`. A cosign manifest without `subject` names it in its `sha256-….sig` tag, or in the signed payload for layouts written by `cosign save`. Signature artifacts are ignored when `scan image` chooses an image.

**Limits.** Only content reachable from `index.json` is read, and each blob must match its digest. Blobs over the [file size limit](../scanning.md#file-size-limit) are skipped. The scanner examines up to 4,096 descriptors and eight levels of nested indexes per layout, 64 signatures per cosign manifest or DSSE envelope, and 16 certificates per signature. An unreadable signature is skipped with a warning and the others are kept. Other attestations, Notation time stamps and remote registry signatures are not read.

## Encrypted keys

The scanner does not decrypt keys. If encryption hides the algorithm, the report omits it. `securedBy` describes the protection:

| Format | Protection |
| --- | --- |
| PKCS#8 | PBES2, PBES1 or PKCS#12 scheme, with dependencies on the key derivation function (KDF) and cipher |
| Legacy PEM | Cipher in `DEK-Info` |
| OpenSSH | Cipher and, for `bcrypt`, a separate dependency on `bcrypt_pbkdf` with the round count |
| OpenPGP | Cipher and a direct dependency on the key's KDF, including string-to-key parameters |

## Key stores

The scanner recognizes JKS, JCEKS and PKCS#12 by content, including extensionless files such as `cacerts`. Check a certificate's `additionalContext` for the entry type and alias:

- `JKS trustedCertEntry: root` identifies a trust anchor.
- `JKS PrivateKeyEntry: server` identifies a certificate in the server key's chain. The private key has its own component.
- `PKCS12 certBag` carries no trust designation.

Stores are read without a password or integrity check. The scanner skips encrypted PKCS#12 contents even with an empty password.

If the scanner skips encrypted contents or fails to parse a recognized store, it warns on stderr with the file path and, for embedded stores, the line number. The scan continues. The CBOM keeps any entries already read and omits the warning.

## OpenSSL trust settings

A PEM block labeled `TRUSTED CERTIFICATE` appends OpenSSL's local trust settings (`X509_AUX`) to the certificate. RHEL, Fedora and UBI store their full CA list in this form in `/etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt`.

Copies of a certificate share a component only when their trusted and rejected lists match. A block without either list, such as a p11-kit anchor without purpose restrictions, shares the component of a plain `CERTIFICATE` copy. Each component with settings has these properties:

| Property | Value |
| --- | --- |
| `cbomkit:certificateSha256` | SHA-256 of the DER certificate, the same in every component of that certificate |
| `cbomkit:opensslTrustedPurposes` | One dotted OID per explicitly trusted purpose |
| `cbomkit:opensslRejectedPurposes` | One dotted OID per explicitly rejected purpose |
| `cbomkit:opensslTrustSettings` | `unreadable` for settings that OpenSSL would refuse to load |

Purposes are deduplicated and sorted by OID. An empty list, as p11-kit writes for a known but untrusted certificate, has the single value `none`. An omitted property means the block has no such list. Unrecognized purposes keep their OIDs. `2.5.29.37.0` (`anyExtendedKeyUsage`) is reported as written, not expanded. The scanner reports the settings without predicting whether a client accepts a chain.

| OID | Purpose |
| --- | --- |
| `1.3.6.1.5.5.7.3.1` | TLS server authentication (`serverAuth`) |
| `1.3.6.1.5.5.7.3.2` | TLS client authentication (`clientAuth`) |
| `1.3.6.1.5.5.7.3.3` | Code signing |
| `1.3.6.1.5.5.7.3.4` | Email protection |
| `1.3.6.1.5.5.7.3.8` | Time stamping |

A plain certificate keeps its usual name, `certificate@id:` followed by `cbomkit:certificateSha256`'s value. A component with settings is named after the SHA-256 of `SEQUENCE { certificate, [0] trusted OPTIONAL, [1] rejected OPTIONAL, [2] NULL OPTIONAL }`, with the sorted lists and `[2]` marking unreadable settings. The alias and key identifier don't contribute. To list every component of each certificate:

```sh
jq '[.components[] | select(.cryptoProperties.assetType == "certificate")
  | {name, sha256: ([.properties[]? | select(.name == "cbomkit:certificateSha256") | .value][0] // (.name | ltrimstr("certificate@id:"))),
     trusted: [.properties[]? | select(.name == "cbomkit:opensslTrustedPurposes") | .value],
     rejected: [.properties[]? | select(.name == "cbomkit:opensslRejectedPurposes") | .value],
     locations: [.evidence.occurrences[].location]}]
  | group_by(.sha256)' cbom.json
```

Each component links to its own subject key and issuers. A certificate signed by an issuer with several components links to each of them. The settings don't add or remove `cbomkit:trustAnchor`, which each component gets from its own occurrences' [trust locations](#trust-store-locations).

## Certificate issuers and trust

**A verified issuer link confirms a signature.** The scanner does not validate a certification path, CA authorization, dates, revocation or client acceptance. An absent property means the fact is unknown.

Follow a certificate's `dependsOn` references to issuer certificates, then each issuer's `subjectPublicKeyRef` to its key. CycloneDX 1.7 also labels issuers in `certificateProperties.relatedCryptographicAssets` with `type: issuer`.

The child's issuer name must match the candidate's subject name. Authority and subject key identifiers must agree when both are present. Several certificates can verify the signature with the same key. A verified self-signature supplies signing parameters without a self-link.

| Certificate property | Meaning |
| --- | --- |
| `cbomkit:selfSigned` | `true` when the subject and issuer names match and the certificate's own public key verifies its signature. The scanner adds no self-link and infers no trust. |
| `cbomkit:trustAnchor` | At least one occurrence is a trusted [key store entry](#key-stores) or comes from a trust location. A self-signature alone is insufficient. |
| `cbomkit:certificateSha256`, `cbomkit:openssl*` | [OpenSSL trust settings](#openssl-trust-settings) of a `TRUSTED CERTIFICATE` block |
| `cbomkit:rootPrograms` | Programs that list this exact certificate as an included root in the [Common CA Database (CCADB)](https://www.ccadb.org/resources) |
| `cbomkit:intermediatePrograms` | Programs that mark this exact intermediate as trusted and not revoked in CCADB |
| `cbomkit:publicIssuerSha256`, `cbomkit:publicIssuerKeyAlgorithm` | Fingerprints and signing-key algorithm of matching public issuers when no scanned issuer verifies |
| `cbomkit:publicIssuerRootPrograms`, `cbomkit:publicIssuerIntermediatePrograms` | Programs that include a matching public issuer as a root or trust it as an intermediate, respectively |
| `cbomkit:publicIssuerPrograms` | Combined list of programs across both issuer roles, retained for existing policies |

CCADB matches exact certificates by whole-DER SHA-256. An offline issuer lookup requires the child's authority key identifier, matching issuer name and a valid signature. It can supply signing parameters even without program trust and never adds occurrences for certificates found only in CCADB.

When several CCADB certificates match the same issuer key, the child lists each program once per role across all matches. For example, a program that includes the root and trusts a cross-signed copy appears in both role lists and once in `cbomkit:publicIssuerPrograms`. The report does not pair individual program names with issuer fingerprints.

### Trust store locations

The scanner recognizes bundles such as `/etc/ssl/certs/ca-certificates.crt` and dedicated directories such as `/etc/pki/ca-trust/source/anchors/`. [Built-in locations](../../src/main/java/org/pqca/scan/file/detect/postprocess/TrustAnchorResolver.java) exclude `/etc/ssl/certs/server.crt`, blocklists and mixed trust/distrust bundles such as `ca-bundle.trust.crt`, whose entries keep their [OpenSSL trust settings](#openssl-trust-settings) instead.

On [Debian and Ubuntu](../../src/main/java/org/pqca/scan/file/detect/debian/DebianTrustDetector.java), local PEM `.crt` files under `/usr/local/share/ca-certificates/` qualify. Packaged ones under `/usr/share/ca-certificates/` must be enabled in the scanned `/etc/ca-certificates.conf`.

Use `--trust-store` to designate application anchors. Paths are relative to the directory or image root, even with a leading `/`. Use `/` separators and omit `..`. Directories include descendants. [Exclusions](../scanning.md#ignoring-files-and-directories) still apply. Private-key chains and standalone PKCS#12 bags keep their original roles. A `TRUSTED CERTIFICATE` block in a trust location is an anchor whatever its [settings](#openssl-trust-settings), so policies should also check its `cbomkit:openssl*` properties.

```sh
cbomkit scan dir ./rootfs --trust-store opt/app/roots.pem --trust-store opt/team/anchors/ -o dir.json
```

### Refreshing the CCADB snapshot

Issuer checks use a local snapshot. Check `cbomkit:ccadbDate` in `metadata.properties` for its UTC download date. To refresh it, run the [update script](../../scripts/update-ccadb.py) from the repository root with [uv](https://docs.astral.sh/uv/):

```sh
uv run --no-project --with asn1crypto python scripts/update-ccadb.py ccadb.json.gz
cbomkit scan dir ./rootfs --ccadb ccadb.json.gz -o directory.json
```

Only the first command downloads data. `scan image` also accepts `--ccadb`. To replace the bundled snapshot, write to `src/main/resources/ccadb.json.gz`. For redistribution, see the [attribution](../../THIRD-PARTY-NOTICES.txt) and [license](../../src/main/resources/META-INF/third-party/CDLA-Permissive-2.0.txt).

## Credentials

Findings include the rule name, such as `credential@jwt`, and the file and starting line. The scanner omits matched values, skips decoded key blocks and never contacts a service to validate credentials.

`--confidence` affects only credentials. The default `medium` includes medium and high confidence findings. Use `low` for broader coverage or `high` to reduce false alarms. Vendor rules usually have high confidence. Generic rules use context such as a nearby username. The scanner filters by confidence before resolving overlapping matches.

The scanner applies [Betterleaks rules](https://github.com/betterleaks/betterleaks/blob/v2.0.2/config/betterleaks.toml) to whole files. It skips [rules requiring a nearby match](https://github.com/cbomkit/cbomkit/issues/415) and [filename-specific rules](https://github.com/cbomkit/cbomkit/issues/414). [Encoded credentials](https://github.com/cbomkit/cbomkit/issues/416), such as a JWT present only in base64, can go undetected.

## OpenSSL configuration

The scanner reads `openssl.cnf`, `openssl.cnf.dist` and files ending in `.openssl.cnf`. It groups TLS and digest settings by section. It omits a setting if its section header or any line of the directive contains a detected credential or decoded key material.

Following [OpenSSL's SSL configuration rules](https://docs.openssl.org/3.5/man5/config/#ssl-configuration), the scanner reports `1.MinProtocol` and `2.MinProtocol` as separate `MinProtocol` settings. It joins continued lines, removes quotes and preserves backslash escapes in values. It skips `.include` directives and leaves variable references such as `$ENV::HOME` untouched.

`Groups = X25519MLKEM768` links both algorithms. `CipherString = DEFAULT` stays literal because the scanner does not expand host OpenSSL defaults.
