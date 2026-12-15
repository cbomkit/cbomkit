# Feature issues for sonar-cryptography

All six features tracked here have merged in `cbomkit/sonar-cryptography`. The CLI builds against an unreleased local `com.ibm:sonar-cryptography-lib:2.0.0-SNAPSHOT` from upstream `main` until a release includes them. [Mapper model](https://github.com/cbomkit/sonar-cryptography/tree/main/mapper/src/main/java/com/ibm/mapper/model) · [CycloneDX output module](https://github.com/cbomkit/sonar-cryptography/tree/main/output/src/main/java/com/ibm/output)

<a name="file-evidence"></a>

## Allow file evidence with a path and optional source coordinates

Implemented in [sonar-cryptography PR #633](https://github.com/cbomkit/sonar-cryptography/pull/633).

A DER public key has a location such as `etc/keys/public.der`. A credential detector can also provide a line number. In 1.8.0, `DetectionLocation` requires a line, offset, keywords and rule bundle in both cases. The CLI currently omits DER findings because it cannot supply truthful coordinates. [DetectionLocation](https://github.com/cbomkit/sonar-cryptography/blob/1.8.0/mapper/src/main/java/com/ibm/mapper/utils/DetectionLocation.java)

**Scope**

Let mapper callers provide a root-relative path, optionally a one-based line, and optionally a column offset when the line is known. Allow file evidence without a rule bundle or excerpt. Update `CBOMOutputFile` to emit only the supplied evidence fields. Keep the existing source-location API usable.

**Acceptance criteria**

- [x] A DER key with only a path produces a CycloneDX 1.6 occurrence whose `location` is exactly `etc/keys/public.der`. The `line`, `offset` and `additionalContext` fields are absent.
- [x] A path and line produce those two fields. A text key beginning on line 3 at column 0 retains both `line: 3` and `offset: 0`. Existing source-scanner occurrence tests still pass.
- [x] The same logical path produces the same evidence for a directory file and a file read from an OCI layer. The temporary path used to store the layer contents never appears in the JSON.

<a name="key-metadata"></a>

## Preserve key encoding and support keys with an unknown algorithm

Implemented in [sonar-cryptography PR #644](https://github.com/cbomkit/sonar-cryptography/pull/644), which closed [issue #634](https://github.com/cbomkit/sonar-cryptography/issues/634).

**Scope**

Callers can supply a key's type, occurrence and format even when the algorithm is unknown. For public keys, the caller can also supply bytes and their matching format. The mapper Base64-encodes those bytes in `relatedCryptoMaterialProperties.value` and preserves the supplied `format`. The existing algorithm-only API remains supported.

**Acceptance criteria**

- [x] For an ML-KEM-768 public key, `algorithmRef` and the key's dependency resolve to the same algorithm component with parameter set `768`. [ML-KEM fixture](https://github.com/cbomkit/cbomkit-theia/blob/v1.3.0/testdata/pqc_key/dir/mlkem768_public.pem)
- [x] When the caller supplies the same DER-encoded `SubjectPublicKeyInfo` bytes from PEM and DER inputs, both public keys report format `DER` and the same Base64 value.
- [x] An encrypted private key with an unknown key algorithm retains its supplied format and occurrence. It omits `value`, `algorithmRef` and the key-algorithm dependency. [Encrypted-key fixture](https://github.com/cbomkit/cbomkit-theia/blob/v1.3.0/testdata/encrypted_key/dir/pbes2.pem)
- [x] Metadata-only keys preserve supplied formats such as `PEM`, `DER` and `OpenSSH` and omit `value`. The output tests validate known- and unknown-algorithm reports against CycloneDX 1.6.

<a name="x509-certificates"></a>

## Emit X.509 certificates with resolvable public-key and signature references

Implemented in [sonar-cryptography PR #646](https://github.com/cbomkit/sonar-cryptography/pull/646), which closed [issue #645](https://github.com/cbomkit/sonar-cryptography/issues/645).

**Scope**

Callers can supply decoded certificate metadata and mapper nodes for the subject's public key and the issuer's signature algorithm. The CycloneDX output module resolves each relationship to the emitted component's `bom-ref`.

**Acceptance criteria**

- [x] PEM and DER encodings of the same certificate preserve the decoded subject, issuer and validity interval. Each report records its input encoding in `certificateFormat`.
- [x] For an EC subject key in a certificate signed with SHA-256 with RSA, `subjectPublicKeyRef` resolves to the public key and its algorithm remains ECDSA. `signatureAlgorithmRef` resolves to the issuer's signature algorithm with OID `1.2.840.113549.1.1.11`.
- [x] The upstream tests validate both reports against CycloneDX 1.6, follow the references in each report and verify that a path-only DER occurrence contains just `location`.

<a name="credential-findings"></a>

## Represent redacted credential findings by type and file occurrence

Implemented in [sonar-cryptography PR #663](https://github.com/cbomkit/sonar-cryptography/pull/663), which closed [issue #648](https://github.com/cbomkit/sonar-cryptography/issues/648).

**Scope**

The `Credential` node accepts a credential type supplied by the detection rule, a scan-root-relative path and a one-based line number. Each type gets one component with its distinct file occurrences. The merged design omits the separate rule ID proposed in the issue.

**Acceptance criteria**

- [x] In `app.conf`, the API token retains lines 2 and 5, and the password retains line 5. Reporting the API token twice on line 2 produces one occurrence there.
- [x] The structured JSON finding records `config/settings.json` and line 3. The serialized report omits the matched value, input field name and source excerpt.
- [x] The report validates against CycloneDX 1.6 and identifies the component as `related-crypto-material` of type `credential`, with the optional `value` field omitted.

**CLI follow-up**

- [x] Reconnect the SecretSifter adapter and rerun the seven-file baseline against the packaged scanner. The adapter emits `Credential` nodes typed by rule name and drops a vendor match inside a reported private-key block. [Coverage baseline](../README.md#secretsifter-coverage-baseline)
- [ ] Review the alpha add-on's packaging and API before production use. The engine is extracted from the ZAP add-on because it is not published as a library.

<a name="openssl-configuration"></a>

## Preserve scoped settings and resolved assets from configuration files

Implemented in [sonar-cryptography PR #674](https://github.com/cbomkit/sonar-cryptography/pull/674), which closed [issue #667](https://github.com/cbomkit/sonar-cryptography/issues/667).

**Scope**

The scanner parses the file, selects reportable settings and resolves their cryptographic assets using the shared mappers. It passes a `Configuration` node the format label, scan-root-relative path, settings and resolved assets. Each setting carries its enclosing sections in outermost-first order, its key, its value as written and an optional one-based line. The scanner reports secrets as `Credential` assets because setting values appear verbatim in the CBOM.

The output emits a CycloneDX 1.6 `data` component named for the path. Its `data` entry has type `configuration`, uses the format as its name and stores the settings in `contents.properties`. Dependencies link the configuration to the resolved assets. A scanner can use `Setting.locationIn(path)` to give an asset occurrence the path, the line when known and the qualified setting key as `additionalContext`.

**Acceptance criteria**

- [x] The OpenSSL fixture retains both protocol bounds under `system_default_sect` and both pairs of cipher suites under their respective directives. The same directive in two sections retains both qualified keys and values. [OpenSSL fixture](https://github.com/cbomkit/cbomkit-theia/blob/v1.3.0/testdata/openssl/dir/openssl.cnf)
- [x] The report preserves the full ordered value `X25519MLKEM768:X25519:P-256`, including unresolved groups. With `CipherString = DEFAULT` and no resolved suite, the report preserves the expression and emits no cipher-suite component.
- [x] Flat settings use the key alone. Nested scopes produce names such as `http:server:ssl_protocols`. Escaping literal colons and backslashes keeps a section such as `VirtualHost *:443` distinct from two nested sections.
- [x] The upstream output tests validate the serialized report against CycloneDX 1.6, check that asset references resolve and verify the setting location on a resolved TLS asset.

**CLI follow-up**

- [x] Parse the OpenSSL settings in the CLI, resolve their assets and verify the packaged scanner's report against the fixture.

<a name="source-scan-results"></a>

## Collect mapper findings across Java, Python and C# scans

Implemented in [sonar-cryptography PR #676](https://github.com/cbomkit/sonar-cryptography/pull/676), which closed [issue #675](https://github.com/cbomkit/sonar-cryptography/issues/675).

**Scope**

`IScannerService.scan(modules, collector)` sends each finding's mapper nodes to the caller. The caller can pass the same `sharedOutput::add` to each language scanner and call `sharedOutput.getBom()` after the last scan. This overload returns timing and file counts with `cbom()` set to `null`. The existing `scan(modules)` entry point returns its per-scan CBOM.

**Acceptance criteria**

- [x] One collector receives findings from both Java modules, the Python file and the C# file and produces one schema-valid CycloneDX 1.6 report. [Upstream collector test](https://github.com/cbomkit/sonar-cryptography/blob/c081160fb12189a77d6eefbbc1ca20e174e65eb1/sonar-cryptography-lib/src/test/java/org/pqca/scanning/multilanguage/SharedCollectorTest.java)
- [x] The indexer distinguishes `first/src/Hash.java:5` (SHA-256) from `second/src/Hash.java:5` (SHA-384). The report also retains Fernet at `python/keys.py:3` and SHA-512 at `dotnet/Hash.cs:4`. One SHA-256 component records both the Java occurrence and the Python occurrence from Fernet.
- [x] Every dependency endpoint resolves to a component in the combined report. A separate test checks that `scan(modules)` still returns the per-scan CBOM.

**CLI follow-up**

- [x] Pass one collector to all three language scans and verify checkout-relative occurrences in the packaged CLI report.

## Remaining gaps

Each gap is marked `TODO(sonar-cryptography)` where the CLI works around it. Run `grep -rn 'TODO(sonar-cryptography)' src` to list them.

- [ ] Publish a release containing PRs #633 through #712 and replace the `2.0.0-SNAPSHOT` dependency. The CLI currently builds against upstream `main` at `839f290f`. [cbomkit-cli#1](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues/1)
- [x] Model the algorithms that protect an encrypted private key, such as PBES2 or the OpenSSH cipher and KDF. Fixed by [sonar-cryptography PR #700](https://github.com/cbomkit/sonar-cryptography/pull/700), which closed [issue #690](https://github.com/cbomkit/sonar-cryptography/issues/690). The CLI reports the PKCS#8, legacy PEM and OpenSSH protection as `securedBy`. [cbomkit-cli#2](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues/2)
- [x] Map SLH-DSA names and OIDs, and the ML-DSA OIDs, in `JcaAlgorithmMapper` and `JcaSignatureMapper`. Fixed by [sonar-cryptography PR #699](https://github.com/cbomkit/sonar-cryptography/pull/699), which closed [issue #691](https://github.com/cbomkit/sonar-cryptography/issues/691). The CLI's own table of the twelve FIPS 205 OIDs is removed, and HashSLH-DSA and HashML-DSA identifiers now map too.
- [x] Share the mapping of OpenSSL cipher lists, protocol bounds and TLS groups, including hybrid groups such as `X25519MLKEM768`. Fixed by [sonar-cryptography PR #698](https://github.com/cbomkit/sonar-cryptography/pull/698), which closed [issue #692](https://github.com/cbomkit/sonar-cryptography/issues/692). The CLI resolves every TLS setting through `OpenSslTlsMapper` and maps only `default_md` itself.
- [x] Merge occurrences of the same certificate into one component. Fixed by [sonar-cryptography PR #707](https://github.com/cbomkit/sonar-cryptography/pull/707), which closed [issue #693](https://github.com/cbomkit/sonar-cryptography/issues/693). The CLI supplies the SHA-256 fingerprint of the DER encoding as the certificate's identity, so its component is named `certificate@id:<fingerprint>`.
- [x] Relativize evidence paths against the scanned project instead of the process-wide `user.dir` property. Fixed by [sonar-cryptography PR #702](https://github.com/cbomkit/sonar-cryptography/pull/702), which closed [issue #694](https://github.com/cbomkit/sonar-cryptography/issues/694). The CLI passes the checkout as the collector's project directory.
- [x] Keep files outside a module when indexing. Fixed by [sonar-cryptography PR #704](https://github.com/cbomkit/sonar-cryptography/pull/704), which closed [issue #695](https://github.com/cbomkit/sonar-cryptography/issues/695). Not adopted by design: the upstream indexers leave out test sources by default, and the CLI's own walk is where its path filters apply, so `scan code` keeps building the modules and `InputFile`s itself.
- [ ] Let callers set a CBOM's lifecycle phase and tool. The output always names the Sonar Cryptography Plugin and the `build` phase, so the CLI removes both from `dir` and `image` reports and sets `post-build` for images itself. [sonar-cryptography#713](https://github.com/cbomkit/sonar-cryptography/issues/713) · `detect/FileAnalyzer.java`
- [ ] Keep a merged certificate's `certificateFormat` only when every copy agrees. A certificate found as both PEM and DER states the format of the copy the directory walk reached first, which depends on the filesystem. [sonar-cryptography#715](https://github.com/cbomkit/sonar-cryptography/issues/715) · `detect/keys/MaterialMapper.java`
- [ ] Map the password-based encryption identifiers of key envelopes: the PKCS#5 and PKCS#12 scheme OIDs, PBES2's KDF and cipher OIDs, and the OpenSSH cipher names. The CLI translates them to names the JCA and OpenSSL mappers accept. [sonar-cryptography#717](https://github.com/cbomkit/sonar-cryptography/issues/717) · `detect/keys/ProtectionMapper.java`
- [ ] Model the `bcrypt_pbkdf` KDF of an OpenSSH container together with its cipher. `SecuredBy` holds one algorithm, so the CLI reports only the cipher. [sonar-cryptography#716](https://github.com/cbomkit/sonar-cryptography/issues/716) · `detect/keys/ProtectionMapper.java`
- [ ] Name PKCS#12 PBE schemes after their cipher and digest. Every one is named `PKCS12`, so two in one report merge into one component and lose their OIDs. [sonar-cryptography#718](https://github.com/cbomkit/sonar-cryptography/issues/718) · `detect/keys/ProtectionMapper.java`
