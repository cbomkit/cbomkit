<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Scanner reference

See [Installation and usage](../README.md#installation) to run your first scan. Each invocation produces one report for one target. Use `scan code` to find how software uses cryptography and `scan dir` or `scan image` to find the keys, certificates, credentials, and settings stored in files.

## Source code

`scan code` groups files under the nearest module recognized by the [Sonar Cryptography indexers](https://github.com/cbomkit/sonar-cryptography/tree/main/sonar-cryptography-lib). It includes loose files and test sources. Evidence paths are relative to the checkout. When multiple languages use the same algorithm, the report lists all occurrences under one component.

Java analysis works on unbuilt source. Compiled classes and dependency JARs in the checkout can help the analyzer resolve types.

### Choosing source languages

`cbomkit scan code --help` lists the languages for which the bundled Sonar Cryptography library provides both an indexer and a scanner. By default the CLI scans all of them. Repeat `--language` to select a subset. Repeating the same name scans that language only once. Selecting an unavailable language exits with code `2` and preserves any existing report.

```sh
cbomkit scan code ./checkout --language csharp -o csharp.json
cbomkit scan code ./checkout --language java --language python -o code.json
```

When migrating from [CBOMkit Action](https://github.com/cbomkit/cbomkit-action/tree/v2.4.0#scanning-options), replace each entry in `CBOMKIT_LANGUAGES` with a separate `--language` option. The second command corresponds to `CBOMKIT_LANGUAGES=java,python`.

With a [custom library](../CONTRIBUTING.md#custom-language-builds), use `go` for Go sources and `cpp` for both C and C++:

```sh
cbomkit scan code ./checkout --language go --language cpp -o code.json
```

The Go analyzer reads `.go` files and uses `go.mod` for module metadata. The C/C++ analyzer groups sources and headers by CMake or Make project. It recognizes `.c`, `.cc`, `.cpp`, `.cxx`, `.c++`, `.h`, `.hh`, `.hpp`, `.hxx`, `.h++`, `.ipp`, `.inl`, `.tpp`, `.cppm`, and `.ixx` regardless of case.

### Git metadata

The CLI looks for a Git worktree starting at the target directory and continuing through its parents. It reads local refs and configuration with JGit without fetching anything. Both CycloneDX versions use the `metadata.properties` names that [CBOMkit reads on upload](https://github.com/cbomkit/cbomkit/blob/fb3e4163a1c2ba8287b430d9628b1ae3fead7c83/src/main/java/com/ibm/usecases/database/commands/handler/StoreCBOMCommandHandler.java#L81-L90).

| Property | Value |
| --- | --- |
| `gitUrl` | The `origin` URL without user information, query, or fragment. HTTP(S), SSH (including `git@host:owner/repo.git`), and Git URLs are supported. For github.com, gitlab.com, and bitbucket.org without an explicit port, the CLI uses the HTTPS repository page so the viewer can link to source lines. |
| `revision` | The checked-out branch. For a detached `HEAD`, the CLI prefers a matching GitHub Actions ref, then a local tag if exactly one points at the commit. |
| `commit` | The full commit ID at `HEAD`. |

In GitHub Actions, run the CLI after checkout with `cbomkit` on `PATH`:

```yaml
- uses: actions/checkout@v7
- run: cbomkit scan code . -o code.json
```

`GITHUB_SERVER_URL` and `GITHUB_REPOSITORY` supply the repository URL, and `GITHUB_REF_NAME` names a detached revision. `GITHUB_SHA` must match `HEAD`, and a configured `origin` must identify the same repository (ignoring transport and a `.git` suffix). Otherwise the checkout alone supplies the values. An attached branch always takes precedence. For an archive without Git data, the CLI accepts the workflow URL, ref, and commit only when the target is `GITHUB_WORKSPACE` itself.

Unknown properties are omitted. A missing remote, detached `HEAD`, or non-Git directory does not prevent scanning. Directory and image scans never inherit Git metadata.

## Directories and images

`scan dir` and `scan image` run the same detectors. Both report paths relative to the scanned root and skip symbolic links, special devices, and files over 4 MiB. Text findings include the opening line when known. Binary files have no line numbers.

### Image selection and authentication

The image scanner uses [ORAS Java](https://github.com/oras-project/oras-java) to resolve a registry tag, digest, or local OCI layout. For a layout with several named images, use `./layout:tag` or `./layout@sha256:…`. For a platform index, the scanner selects its sole entry or the unique Linux entry for the host CPU.

Registry scans first try an anonymous pull. On HTTP `401`, `403`, `404`, or `429`, the CLI retries with the credentials configured for ORAS. An explicit `http://` reference stays anonymous.

The scanner applies plain, gzip, or zstd tar layers in manifest order, including replacements, whiteouts, opaque directories, and regular-file hard links. It stores file bodies temporarily on disk and scans only files present in the [final filesystem](https://github.com/opencontainers/image-spec/blob/main/layer.md).

### Certificates and keys

- **X.509:** Each certificate links to its subject key, its signature algorithm, and any [verified issuers](#certificate-issuers-and-trust) found in the scan. Copies of the same certificate share one component named after the SHA-256 fingerprint of its DER encoding, with an occurrence for each copy.
- **PKCS#7:** The scanner identifies bundles by structure regardless of filename. It reads binary DER or BER and PEM blocks labeled `PKCS7`, `CMS`, or `CERTIFICATE`. Each certificate in the bundle is reported separately.
- **PKCS#10:** A signing request contributes the requester’s public key, with `PKCS#10 request` in the occurrence’s `additionalContext`. The scanner recognizes binary DER and PEM blocks labeled `CERTIFICATE REQUEST` or `NEW CERTIFICATE REQUEST` regardless of filename. Only issued certificates produce X.509 certificate components.
- **SSH public keys:** The scanner reads RFC 4716 (`SSH2 PUBLIC KEY`) blocks and OpenSSH public-key lines, including `authorized_keys` entries with options. Apache MINA SSHD may skip entries with escaped quotes in options or empty SSH2 header values. For an OpenSSH certificate, `additionalContext` distinguishes the `OpenSSH certified key` from the `OpenSSH signing CA key`. The report omits comments, commands, and other SSH options.
- **PEM, OpenSSH, and binary DER:** Each key links to its algorithm when known. A public key carries its DER `SubjectPublicKeyInfo` as the value. For indented PEM blocks in YAML and single-line strings with escaped line breaks, evidence points to the original `BEGIN` marker. JSON escapes such as `\/` and `\u002B` are decoded inside the block.
- **Kubernetes:** The scanner decodes one layer of base64 in `Secret.data`, `ConfigMap.binaryData`, and the kubeconfig fields `certificate-authority-data`, `client-certificate-data`, and `client-key-data`. Keys, certificates, and stores found inside a value have the line and column where the value starts.
- **OpenPGP:** The scanner reads ASCII-armored public and private key blocks and binary key rings. Each primary key and subkey has its own component with its algorithm, size, and, for elliptic curves, curve name.

The key size comes from the modulus for RSA and RSA-PSS and from the parameter `p` for DSA. A DSA key that omits its parameters has no reported size. Explicit EC parameters resolve to the same algorithm as a named curve when the curve, generator, and order match. Otherwise the report lists `EC` without a curve.

CycloneDX 1.7 reports the serial number and any stated basic constraints, key usages, extended key usages, subject alternative names, and subject and authority key identifiers. A missing CA flag remains absent. The certificate `fingerprint` hashes the DER `TBSCertificate` without the signature. The component identity hashes the entire certificate. Public key fingerprints hash DER `SubjectPublicKeyInfo`.

RSA and RSA-PSS signatures give the issuer’s modulus length in octets, even if the issuer’s certificate is missing. For example, `RSA-PKCS1-1.5-SHA-256-4096` identifies a 512-byte signature. An ECDSA signature alone does not identify a curve.

### Certificate issuers and trust

The scanner matches issuer and subject distinguished names across all files. If both key identifiers are present, the child’s authority key identifier must match the candidate’s subject key identifier. The scanner verifies the signature with each candidate’s public key. Several certificates can hold the same signing key, so a child can have several verified issuers.

In both CycloneDX versions, follow the child’s `dependsOn` references to the issuer certificates. In 1.7, `certificateProperties.relatedCryptographicAssets` also identifies each with `type: issuer`. Follow the issuer’s `subjectPublicKeyRef` to its key. A verified self-signature supplies signing-key parameters without a self-link. For example, a P-384 leaf signed by a P-256 issuer using SHA-256 references `ECDSA-secp256r1-SHA-256`.

The following certificate `properties` describe separate observations. Program names appear once per program.

| Property | Meaning |
| --- | --- |
| `cbomkit:trustAnchor` | `true` if at least one occurrence is a trusted key store entry or comes from a [recognized or explicitly designated trust location](#trust-store-locations). A self-signature alone does not confer this role. |
| `cbomkit:rootPrograms` | The exact certificate’s whole-DER SHA-256 matches a root marked `Included` by the named program in the [Common CA Database (CCADB)](https://www.ccadb.org/resources). |
| `cbomkit:intermediatePrograms` | The exact certificate matches an intermediate marked `Trusted` by the program and `Not Revoked` in CCADB. |
| `cbomkit:publicIssuerSha256`, `cbomkit:publicIssuerPrograms`, `cbomkit:publicIssuerKeyAlgorithm` | When no scanned issuer verifies, these record the matching public issuer certificate fingerprints, programs, and signing-key algorithm from CCADB. For example, `EC-secp256r1` describes the issuer’s key, not the leaf’s. |

The offline lookup requires the child’s authority key identifier, a matching issuer name, and a valid signature. It adds no certificate occurrences for data found only in CCADB. A disclosed CA key can supply signing parameters even when no program lists the CA as trusted.

These are inventory facts. The scanner does not validate a certification path, check CA authorization, validity dates, revocation or program-specific constraints, or decide whether a client would accept the certificate. An absent property leaves that fact unknown.

### Trust store locations

The scanner recognizes trusted [key store entries](#key-stores), including JDK `cacerts`, by content at any path. For certificate files, it recognizes specific bundle filenames and directories dedicated to anchors. For example, `/etc/ssl/certs/ca-certificates.crt` is a bundle, but `/etc/ssl/certs/server.crt` is an ordinary certificate.

| System | Examples of recognized locations |
| --- | --- |
| Debian and Ubuntu | `/etc/ssl/certs/ca-certificates.crt`, local PEM `.crt` files below `/usr/local/share/ca-certificates/`, and packaged PEM `.crt` files under `/usr/share/ca-certificates/` selected by the scanned `/etc/ca-certificates.conf`. Commented, disabled (`!`), and unlisted entries do not qualify. |
| RHEL and Fedora | `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem`, `/etc/pki/ca-trust/source/anchors/`, `/usr/share/pki/ca-trust-source/anchors/` |
| Arch Linux | `/etc/ca-certificates/extracted/tls-ca-bundle.pem`, `/etc/ca-certificates/trust-source/anchors/`, `/usr/share/ca-certificates/trust-source/anchors/` |
| SUSE | `/etc/ssl/ca-bundle.pem`, `/etc/pki/trust/anchors/`, `/usr/share/pki/trust/anchors/` |
| Alpine and Android | `/etc/ssl/cert.pem` (Alpine), `/system/etc/security/cacerts/` (Android) |

The [built-in locations](../src/main/java/org/pqca/detect/keys/TrustStoreLocations.java) exclude blocklist directories and mixed trust/distrust bundles such as `ca-bundle.trust.crt`. A certificate found there can still be an anchor through another occurrence.

Use `--trust-store` for an application-specific certificate file or a directory of anchors:

```sh
cbomkit scan dir ./rootfs --trust-store opt/app/roots.pem --trust-store opt/team/anchors/ -o dir.json
cbomkit scan image ./oci-layout --trust-store /opt/app/roots.pem -o image.json
```

Paths are literal, slash-separated, and relative to the scanned directory or image root, even with a leading `/`. A directory includes all descendants. The option only classifies files already in the scan, so ignore rules still apply. It does not promote private-key chains or standalone PKCS#12 bags to trusted entries.

### Refreshing the CCADB snapshot

Scans read the bundled snapshot locally and never fetch certificates or check for updates. When the scanner uses a snapshot, `metadata.properties` includes its UTC download date as `cbomkit:ccadbDate`. To refresh it independently of the CLI, run the [update script](../scripts/update-ccadb.py) from a checkout with [uv](https://docs.astral.sh/uv/). Only the first command downloads data:

```sh
uv run --no-project --with asn1crypto python scripts/update-ccadb.py ccadb.json.gz
cbomkit scan dir ./rootfs --ccadb ccadb.json.gz -o directory.cbom.json
cbomkit scan image ./oci-layout --ccadb ccadb.json.gz -o image.cbom.json
```

The script joins CCADB’s certificate and PEM reports by SHA-256, verifies each downloaded fingerprint, and stores the subject name, subject key identifier when present, public key and program status. It omits revoked records without a published certificate. To replace the bundled copy, use `src/main/resources/ccadb.json.gz` as the script’s output. For redistribution, see the [attribution](../THIRD-PARTY-NOTICES.txt) and [CDLA-Permissive-2.0 license](../src/main/resources/META-INF/third-party/CDLA-Permissive-2.0.txt).

### Key stores

The scanner recognizes JKS, JCEKS, and PKCS#12 by content, including extensionless files such as `cacerts`. Each certificate occurrence includes the store type, entry type, and available alias in `additionalContext`. For example, `JKS trustedCertEntry: root` identifies a trusted entry, while `JKS PrivateKeyEntry: server` identifies a certificate in the server key’s chain. `PKCS12 certBag` identifies a certificate-only export without a trust designation. A private key entry gets its own component without the key bytes.

The scanner reads stores without a password or integrity check. It skips encrypted PKCS#12 contents, warns on standard error with the file path and line when known, and reports the entries it can read. This also applies to contents encrypted with an empty password.

If a store cannot be parsed, look for a `configuration` named `pkcs12`, `jks`, or `jceks` with `status` set to `unreadable` at the store’s path.

### Encrypted keys

The scanner records the key’s format and occurrence without decrypting it. If encryption hides the algorithm, the report omits it. The `securedBy` relationship describes the protection:

| Format | Protection recorded |
| --- | --- |
| PKCS#8 | PBES2, PBES1, or PKCS#12 scheme, with dependencies on the key derivation function (KDF) and cipher. |
| Legacy PEM | The cipher in `DEK-Info`. |
| OpenSSH | The cipher. For `bcrypt`, the key also depends on `bcrypt_pbkdf`. Its round count appears in the KDF name and `parameterSetIdentifier` when available. |
| OpenPGP | The cipher. Each key also depends directly on its own KDF, including string-to-key (S2K) parameters. |

For example, an Ed25519 OpenSSH key protected with `aes256-ctr` and 16 rounds references `Ed25519` as its algorithm and `AES-256-CTR` in `securedBy`. It depends on both plus `bcrypt_pbkdf-16`.

For OpenPGP, `OpenPGP-S2K-Iterated-Salted-SHA-256-65536-octets` hashes 65,536 octets, while `Argon2id-65536-3-4` uses 65,536 KiB of memory, three passes, and four lanes.

### JAR identification

With `--identify-jars --bom input.json`, the scanner inspects regular `.jar`
files under the scan root or in the final OCI filesystem. Ignore rules apply.
It runs no build, loads no target classes and performs no package lookups.

Each file has an occurrence path and a `cbomkit:jar:status` property. For a
unique match, `cbomkit:jar:componentRef` points to the input component and
`cbomkit:jar:evidence` records the strongest matching signal:

- `sha512` or `sha256` matches the whole archive. All declared SHA-512 and
  SHA-256 values must agree. Other hash algorithms are ignored. A digest
  can identify a classified JAR or a component with a generic package URL.
- `maven` matches a single embedded Maven `pom.properties` group, artifact
  and version to a Maven package URL. Classifiers cannot be verified this way.
- `path` matches an exact component occurrence relative to the scan root,
  allowing a leading slash. A path alone does not verify the contents.
  Without a package URL, a path match must agree with the embedded Maven
  name, group and version wherever declared.

Conflicting candidates, digest or coordinate mismatches, missing references
and unmatched files have no owner link. Inspect the status for the reason.
The scanner skips archives over 128 MiB, limits inspection to 100,000 entries
and reads at most 64 KiB of Maven metadata plus one byte to detect overflow.
Malformed archives and multiple Maven records are reported separately.
It does not unpack nested JARs or attribute classes in shaded archives.

`cbomkit:jar:relationship` describes the supplied `dependsOn` graph from
`metadata.component`. A direct edge takes precedence over a transitive path.
The subject itself is marked `subject`. A missing path yields `unknown`.
Components with CycloneDX scope `excluded` or explicit `test` or `build`
values in `maven:scope` or `cbomkit:jar:scope` are reported separately and
excluded from graph traversal. Otherwise supply a runtime-only graph or
exclude build and test files with `--ignore`. The scanner does not infer
scope from filenames, analyze method calls or establish runtime usage.

### OpenSSL configuration

The report groups TLS and digest settings by section and links them to the protocols, cipher suites, groups, and digests they resolve to. A hybrid group such as `X25519MLKEM768` resolves to both of its algorithms. Expressions such as `CipherString = DEFAULT` remain in the settings without a resolved asset.

### Detecting credentials

The scanner uses [Betterleaks 2.0.2 rules](https://github.com/betterleaks/betterleaks/blob/v2.0.2/config/betterleaks.toml) locally. Each finding records the rule name, for example `credential@jwt` or `credential@generic-password`, and the file and line where the match begins. The report omits matched values. The scanner makes no network calls to validate credentials. Decoded keys are reported as keys, and the credential detector skips matches inside them.

`--confidence` filters findings before more specific matches suppress overlapping ones. At the default `medium`, a low-confidence password cannot hide a medium-confidence API key on the same line. Vendor rules such as `sendgrid-api-token` are mostly `high`. Generic password and API-key rules consider context, such as a nearby username.

```sh
cbomkit scan dir ./checkout -o dir.json                   # medium and high
cbomkit scan dir ./checkout --confidence low -o all.json  # all levels
cbomkit scan dir ./checkout --confidence high -o high.json
```

The initial comparison of the [credential engine](https://github.com/cbomkit/cbomkit/commit/5ff770375c4b21cb15ef4aa84deae453eeb0ef59) used 1,893 Betterleaks rule tests as files, [GitHub’s public fixtures](https://github.com/advanced-security/secret-scanning-custom-patterns) with 49 labeled secret lines, and 2,344 tracked files from `cbomkit/sonar-cryptography`.

| `--confidence` | Rule tests: found | Rule tests: false alarms | GitHub: found | GitHub: other lines | sonar-cryptography: lines |
| --- | --- | --- | --- | --- | --- |
| `low` | 100% of 1,054 | 170 of 839 | 29 | 24 | 27 |
| `medium` (default) | 97% | 59 | 18 | 16 | 8 |
| `high` | 87% | 41 | 12 | 5 | 6 |

Of 504 pinned rules, 410 can report credentials and 8 run only as optional parts. For example, `aws-access-token` reports the access key ID even without a secret key. A matching `aws-secret-access-key` within five lines suppresses an overlapping generic API-key finding without producing a second credential.

The CLI skips 86 rules:

- 36 rules that require another match nearby, such as `azure-ad-client-secret` with its tenant and client IDs, and 43 other component-only rules ([#415](https://github.com/cbomkit/cbomkit/issues/415)).
- 7 rules limited to specific filenames, such as `pkcs12-file` and `kubernetes-secret-yaml` ([#414](https://github.com/cbomkit/cbomkit/issues/414)).

Betterleaks scans fragments of about 100 KB, while the CLI evaluates a whole file of up to 4 MiB at once. This can change the context a filter sees. Betterleaks also scans decoded base64, hex, percent, and Unicode escapes. The CLI scans text as written, so it misses a JWT that appears only in base64-encoded text ([#416](https://github.com/cbomkit/cbomkit/issues/416)).

## Ignoring files and directories

Each `--ignore` accepts one pattern. Quote patterns in your shell and repeat the option for additional exclusions. `scan code` and `scan dir` also read `.cbomkitignore` at the target root. Use one pattern per line. Blank lines and lines beginning with `#` are skipped. The ignore file itself is excluded. Image scans use only the command-line patterns.

Patterns match paths relative to the scanned root, including the final filesystem of an image. Code scans filter paths before analysis.

| Pattern | What it ignores |
| --- | --- |
| `*.pem` | PEM files at any depth. A pattern without a slash matches a filename anywhere. |
| `/local.key` | Only `local.key` at the scan root. A leading `./` also anchors a name. |
| `testdata/` or `testdata/**` | The root `testdata` directory and everything below it. A slash anywhere anchors a pattern to the root. |
| `**/testdata/` | Every `testdata` directory and everything below it. |
| `src/*/gen/` | Each `gen` directory one level below `src/`. |
| `docs/*` | Files directly in `docs/`. Its subdirectories are still scanned. |
| `pages/\[id\]/` | The directory named `[id]`. A backslash matches the next character literally. |

In [doublestar syntax](https://github.com/bmatcuk/doublestar#patterns), `*` and `?` match within one path segment. `**` matches any number of segments when it stands between slashes. `[a-z]`, `[!a]`, and `{a,b}` match a class or an alternative. A malformed pattern, such as `[a` or `src/{a,b`, exits with code `2` before writing a report.

## CycloneDX version

All scanners accept `--spec-version 1.7` (default) or `--spec-version 1.6`. Both versions include the dependency graph and occurrence locations.

CycloneDX 1.7 adds typed links in `relatedCryptographicAssets` and registry identifiers in `algorithmFamily` and `ellipticCurve` where available. For example, a P-256 key’s algorithm keeps `curve: secp256r1` and adds `ellipticCurve: nist/P-256`.

## Lifecycle phase

`scan dir` omits `metadata.lifecycles` by default. Use `--phase` when you know which stage the files represent:

```sh
cbomkit scan dir ./rootfs --phase post-build -o rootfs.json
cbomkit scan dir /etc --phase operations -o system.json
```

Choose `design`, `pre-build`, `build`, `post-build`, `operations`, `discovery`, or `decommission`. The phase changes only the metadata.

`scan code` always reports `build` and `scan image` always reports `post-build`. Both reject `--phase`. Every report names CBOMkit as its first tool. Code scans also name the Sonar Cryptography Plugin.
