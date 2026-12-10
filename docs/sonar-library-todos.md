# Feature issues for sonar-cryptography

These six issues target `cbomkit/sonar-cryptography`. Each heading is a proposed issue title. The CLI currently consumes `com.ibm:sonar-cryptography-lib:1.8.0`. Library tests can supply the decoded fixture data directly to the mapper and validate the generated CycloneDX 1.6 JSON. The CLI can connect its detectors after a library release. [Mapper model](https://github.com/cbomkit/sonar-cryptography/tree/1.8.0/mapper/src/main/java/com/ibm/mapper/model) · [CycloneDX output module](https://github.com/cbomkit/sonar-cryptography/tree/1.8.0/output/src/main/java/com/ibm/output)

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

The mapper currently constructs a `Key` from an algorithm. For a known key, the output contains a dependency on that algorithm but omits the key format and `algorithmRef`. For an encrypted private-key envelope, a detector can identify the key type and encoding even when the underlying key algorithm is unavailable. [Key model](https://github.com/cbomkit/sonar-cryptography/blob/1.8.0/mapper/src/main/java/com/ibm/mapper/model/Key.java)

**Scope**

Allow public and private key nodes to carry an encoding and an optional algorithm. Map the encoding to `relatedCryptoMaterialProperties.format`. When an algorithm is present, use the emitted algorithm component's `bom-ref` for both `algorithmRef` and the key's dependency. Existing callers that supply only an algorithm should continue to work.

**Acceptance criteria**

- [ ] The ML-KEM-768 public-key fixture produces a `public-key` with format `PEM`. Its `algorithmRef` and dependency resolve to the same ML-KEM-768 component with parameter set `768`. [ML-KEM fixture](https://github.com/cbomkit/cbomkit-theia/blob/v1.3.0/testdata/pqc_key/dir/mlkem768_public.pem)
- [ ] The PBES2 fixture produces a `private-key` with format `PEM` and its file occurrence. The underlying key algorithm is unknown, so the output omits its `algorithmRef` and key-algorithm dependency. [Encrypted-key fixture](https://github.com/cbomkit/cbomkit-theia/blob/v1.3.0/testdata/encrypted_key/dir/pbes2.pem)
- [ ] Mapper tests also pass explicit `DER` and `OpenSSH` encodings and verify their serialized values. Both the known- and unknown-algorithm reports validate against CycloneDX 1.6.

<a name="x509-certificates"></a>

## Emit X.509 certificates with resolvable public-key and signature references

An X.509 certificate contains the subject's public key and identifies the algorithm the issuer used to sign it. The existing mapper can represent the key and algorithms, but has no certificate node to connect them. The CLI currently omits the certificate and its embedded key. [Theia certificate mapping](https://github.com/cbomkit/cbomkit-theia/blob/v1.3.0/provider/cyclonedx/mapper/certificate.go)

**Scope**

Accept decoded certificate fields and references to mapper nodes for the subject public key and signature algorithm. Emit a CycloneDX 1.6 certificate asset with subject, issuer, validity interval and encoding. Resolve both references inside the output module, where component identifiers are assigned. Path-only evidence is needed for the DER case.

**Acceptance criteria**

- [ ] For Theia's CA certificate, `certificateProperties` contains the decoded subject and issuer names, the validity interval from `2015-09-14T08:50:19Z` to `2025-09-11T08:50:19Z`, and format `PEM`. [Certificate fixture](https://github.com/cbomkit/cbomkit-theia/blob/v1.3.0/testdata/certificate/dir/cert.pem)
- [ ] `subjectPublicKeyRef` resolves to a public-key component associated with RSA. `signatureAlgorithmRef` resolves to the SHA-256 with RSA signature algorithm and preserves its OID, `1.2.840.113549.1.1.11`.
- [ ] The DER encoding of the same certificate produces the same certificate facts and resolved relationships, with format `DER` and a path-only occurrence. Validate both reports against CycloneDX 1.6 and compare their relationships by following the generated references.

<a name="credential-findings"></a>

## Represent redacted credential findings by rule and occurrence

SecretSifter can report two rules for the same token. Its display name can also include a JSON field name copied from the input. The CLI's test adapter already extracts a static rule ID and a physical line, but the shared mapper has no credential-finding node. [SecretSifter release](https://github.com/OWASP/SecretSifter/releases/tag/zap-v1.0.0) · [CLI adapter tests](https://github.com/n1ckl0sk0rtge/cbomkit-cli/blob/8ae941cb1560d6d8eea0e0e49e2e437d42f0da89/src/test/java/org/cbomkit/cli/SecretSifterIT.java)

**Scope**

Add a detector-independent node for a credential finding. Accept the credential type, static rule ID, root-relative path and one-based line. Emit related cryptographic material of type `credential` and preserve each rule's occurrences. Keep matched values, source excerpts and detector display names outside the node's API. This uses the path-and-line evidence feature.

**Acceptance criteria**

- [ ] Two `JWT_TOKEN_001` findings in `jwt/test_jwt.txt` retain lines 1 and 2. The `GENERIC_KV` and `SENDGRID_KEY_001` findings in `vendors/sendgrid.py` both survive at line 1. [Theia secret fixtures](https://github.com/cbomkit/cbomkit-theia/tree/v1.3.0/testdata/secrets/dir)
- [ ] For the structured JSON fixture, the report contains `JSON_WALK` at the value's physical line 3. Searching the entire serialized JSON finds neither the matched token nor the input field name containing it.
- [ ] The serialized report validates against CycloneDX 1.6, identifies the material as a credential and omits the material’s optional `value` field.

After a library release, the CLI can reconnect its adapter and rerun the seven-file baseline against the packaged scanner. The alpha add-on’s packaging and API still need review before production use. [Coverage baseline](https://github.com/n1ckl0sk0rtge/cbomkit-cli/blob/8ae941cb1560d6d8eea0e0e49e2e437d42f0da89/README.md#secretsifter-coverage-baseline)

<a name="openssl-configuration"></a>

## Preserve section-scoped TLS settings from OpenSSL configuration

An OpenSSL file can declare protocol bounds, cipher lists and groups for a named profile. The mapper can describe TLS protocols and cipher suites, but the output cannot identify which file, section and directive declared a setting. The CLI currently omits these declarations. [Theia OpenSSL detector](https://github.com/cbomkit/cbomkit-theia/blob/v1.3.0/scanner/plugins/opensslconf/opensslconf.go)

**Scope**

Accept a configuration file's logical path and the recognized settings selected by a detector. Emit a file component with section-qualified properties and reuse the existing protocol, cipher-suite and curve mappings for recognized values. The CLI owns parsing and filtering. Only reportable values should cross the mapper boundary.

**Acceptance criteria**

- [ ] For the `system_default_sect` fixture, the file retains `MinProtocol = TLSv1.2` and `MaxProtocol = TLSv1.3` as distinct bounds. The two entries in `CipherString` and the two TLS 1.3 entries in `Ciphersuites` stay associated with their respective directives. [OpenSSL fixture](https://github.com/cbomkit/cbomkit-theia/blob/v1.3.0/testdata/openssl/dir/openssl.cnf)
- [ ] The `Groups` declaration retains `X25519MLKEM768:X25519:P-256`, including names the curve mapper does not recognize. A `CipherString` expression such as `DEFAULT` remains a declaration and produces no individual suite named `DEFAULT`.
- [ ] A test with the same directive in two sections preserves both section/value pairs. The report validates against CycloneDX 1.6 and every emitted reference to a mapped asset resolves within it.

<a name="source-scan-results"></a>

## Collect mapper findings across Java, Python and C# scans

`ScannerService.accept(List<INode>)` already receives mapper nodes, but each language service writes them to its own output collector. The public scan result exposes an assembled CBOM. A caller scanning a multilingual checkout therefore has to merge per-language reports after component identifiers have been assigned. [ScannerService](https://github.com/cbomkit/sonar-cryptography/blob/1.8.0/sonar-cryptography-lib/src/main/java/org/pqca/scanning/ScannerService.java)

**Scope**

Expose mapper findings to a caller, for example through a caller-supplied collector, so one `CBOMOutputFile` can receive findings from all three analyzers. Preserve the existing scan entry point and per-scan CBOM for callers that use them. This change can ship independently of filesystem scanning.

**Acceptance criteria**

- [ ] A caller scans both Java modules, the Python file and the C# file in the fixture checkout through one collector and generates one schema-valid CycloneDX 1.6 report. [Multi-language checkout](https://github.com/n1ckl0sk0rtge/cbomkit-cli/tree/8ae941cb1560d6d8eea0e0e49e2e437d42f0da89/src/test/fixtures/checkout)
- [ ] The report retains SHA-256 at `first/src/Hash.java:5`, SHA-384 at `second/src/Hash.java:5`, Fernet at `python/keys.py:3`, and SHA-512 at `dotnet/Hash.cs:4`. The two Java files with the same basename have distinct occurrences.
- [ ] All emitted dependency endpoints resolve in the combined report. A test using the existing scan API still receives its per-scan CBOM.
