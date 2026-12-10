# Sonar library TODOs for filesystem scanning

The CLI pins `com.ibm:sonar-cryptography-lib:1.8.0`. Directory and image scans pass the same root-relative file paths to one detector. It emits Sonar mapper nodes for keys and their algorithms. The library's `CBOMOutputFile` turns those nodes into CycloneDX 1.6 components and dependencies. These TODOs describe the remaining upstream work and the CLI fixtures that can verify it. [Sonar mapper model](https://github.com/cbomkit/sonar-cryptography/tree/1.8.0/mapper/src/main/java/com/ibm/mapper/model) · [Sonar output module](https://github.com/cbomkit/sonar-cryptography/tree/1.8.0/output/src/main/java/com/ibm/output) · [Theia mappings](https://github.com/cbomkit/cbomkit-theia/tree/v1.3.0/provider/cyclonedx/mapper)

## X.509 certificates

- [ ] Add a certificate node carrying subject, issuer, validity interval, certificate format, public key and signature algorithm. The output module should emit a certificate component with `subjectPublicKeyRef` and `signatureAlgorithmRef` pointing to the correct components in the same report. Preserve the signature algorithm OID.
- [ ] Scan Theia's `certificate/dir/cert.pem` and its DER encoding. Resolve both references and check the referenced asset types, the public key's algorithm, and certificate metadata. The CLI currently omits the certificate and its embedded key.

## File evidence

- [ ] Support a root-relative path on its own, a path and line, or a full source span. Allow file detectors to supply evidence without a source-rule bundle or excerpt. Keep source-scanner line and offset behavior compatible. [DetectionLocation](https://github.com/cbomkit/sonar-cryptography/blob/1.8.0/mapper/src/main/java/com/ibm/mapper/utils/DetectionLocation.java)
- [ ] Scan a DER public key and assert that the occurrence has its logical path and omits the line and offset. Compare that evidence in a directory and an image. The CLI currently reports only text key encodings, where the opening line and column are known.

## Credential findings

- [ ] Add a node for a redacted credential finding. The output should carry the credential type, static detector rule ID, relative path and one-based source line. Multiple rules can match at one location. The node should have no fields for matched values, source excerpts, or dynamic display names.
- [ ] Restore the shared SecretSifter adapter to the packaged file scanner once this node is available. The pinned ZAP engine and adapter currently run in the test suite. Reuse its seven-file coverage baseline and structured JSON case. Verify that neither a token nor a JSON key containing that token reaches the serialized CBOM. Recheck the alpha add-on's packaging and API before release. [Pinned SecretSifter release](https://github.com/OWASP/SecretSifter/releases/tag/zap-v1.0.0)

## OpenSSL configuration

- [ ] Add a configuration-file node that associates recognized OpenSSL directives with their section and file path. Preserve the roles of `MinProtocol` and `MaxProtocol`, the distinct `CipherString` and `Ciphersuites` lists, and the declared groups or curves. Only allow reportable configuration values across the mapping boundary.
- [ ] Verify the file and section properties from Theia's `openssl/dir/openssl.cnf`. Reuse the library's protocol, cipher-suite and curve mappings for recognized values. Keep expressions such as `DEFAULT` distinguishable from individual suites. The CLI currently omits OpenSSL declarations. [Theia OpenSSL detector](https://github.com/cbomkit/cbomkit-theia/blob/v1.3.0/scanner/plugins/opensslconf/opensslconf.go)

## Key metadata

- [ ] Carry the key encoding (PEM, DER or OpenSSH) on the key and map its algorithm to `relatedCryptoMaterialProperties.algorithmRef`. The current output includes a dependency from the key to its algorithm. Check that the new reference resolves to the same component using `pqc_key/dir/mlkem768_public.pem`.
- [ ] Allow a public or private key whose algorithm is unknown. A recognized encrypted private-key envelope should produce a private-key component with its encoding and location, even when the underlying algorithm is unavailable. The CLI skips these envelopes today.

## Source scan results

- [ ] Expose the mapper nodes from the Java, Python and C# analyzers, or accept a caller-supplied output collector. Each analyzer currently returns an already-built CBOM. The CLI merges these reports in memory. [ScannerService](https://github.com/cbomkit/sonar-cryptography/blob/1.8.0/sonar-cryptography-lib/src/main/java/org/pqca/scanning/ScannerService.java)
- [ ] Run the multi-module checkout in `src/test/fixtures/checkout` through one collector. Verify all language findings, checkout-relative occurrences, and resolved dependencies across modules in the final CycloneDX 1.6 report.
