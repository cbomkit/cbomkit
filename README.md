# CBOMkit CLI

A standalone Java 21 proof of concept for creating a CycloneDX JSON cryptography bill of materials. Each invocation scans one target and writes one report at `-o`. The default is CycloneDX 1.7.

## Build and run

Use Maven 3.9 or newer with JDK 21. Check `mvn -version` to see which Java installation Maven uses. The CLI currently builds against an unreleased `com.ibm:sonar-cryptography-lib:2.0.0-SNAPSHOT` from your local Maven repository. Install it from a checkout of `cbomkit/sonar-cryptography` at `main` with `mvn -Psonar-cryptography-lib -pl sonar-cryptography-lib -am -DskipTests install`. Switch `sonar-cryptography.version` in `pom.xml` to the first release that includes the upstream changes listed in [#1](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues/1) once it is published to GitHub Packages. That registry needs a Maven server with the ID `github` and package-read credentials. [GitHub Packages Maven setup](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-apache-maven-registry) · [Upstream build workflow](https://github.com/cbomkit/sonar-cryptography/blob/main/.github/workflows/maven-publish.yml)

For IntelliJ IDEA, run `mvn generate-resources install:install-file@secretsifter` once per SecretSifter version, then reload the Maven project. This installs the verified engine and rules in your local Maven repository so IntelliJ can resolve `com.secretscanner`.

From the root of this repository, build and add the packaged launcher to your shell's path.

```sh
mvn clean verify
export PATH="$PWD/target/cbomkit-dist/cbomkit:$PATH"

cbomkit scan --help
cbomkit scan code ./checkout -o code.json
cbomkit scan dir ./rootfs -o dir.json
cbomkit scan image registry.example.org/app:1.0 -o image.json
cbomkit scan image ./oci-layout -o layout.json
```

To move the CLI to another machine, unpack `target/cbomkit-dist.tar.gz` and keep its `cbomkit` launcher, JAR, and `lib/` directory together. The destination needs Java 21. The launcher uses `JAVA_HOME` when set. For the bundled scanners, you can also run `java -jar cbomkit.jar` with the same arguments from the distribution directory.

A successful scan replaces any previous report at the specified path. An empty target produces a valid empty CBOM. A scan failure exits with a nonzero status and preserves the previous report.

## Choosing the CycloneDX version

Every scanner accepts `--spec-version 1.7` (the default) or `--spec-version 1.6`. Use 1.6 for consumers that require the older schema:

```sh
cbomkit scan dir ./rootfs --spec-version 1.6 -o dir.json
```

CycloneDX 1.7 adds typed links in `relatedCryptographicAssets` and registry identifiers in `algorithmFamily` and `ellipticCurve` where available. For example, a P-256 key's algorithm keeps `curve: secp256r1` and adds `ellipticCurve: nist/P-256`. Both versions include the dependency graph and occurrence locations. An unsupported version exits with status 2 before the scan starts.

## What the commands inspect

- `scan code` analyzes Java, Python, and C# code in one local checkout. It groups files under the nearest module recognized by the upstream indexers and includes loose files. All three analyzers send their findings to one collector, so an asset found in several languages is one component with every occurrence. Evidence paths are relative to the checkout. The command can scan unbuilt Java code. Available bytecode and dependency jars in the checkout can improve Java type resolution. [Upstream analyzers](https://github.com/cbomkit/sonar-cryptography/tree/main/sonar-cryptography-lib)
- `scan dir` reports X.509 certificates and public and private keys in PEM, OpenSSH and binary DER files. It also reports each certificate in a PKCS#7 bundle such as a `.p7b`, in binary DER or BER form and in PEM blocks labelled `PKCS7`, `CMS` or `CERTIFICATE`. A bundle is recognized by its structure, whatever the file is called. A text finding records the path and opening line. A binary DER finding records only the path. Each key links to its algorithm, and each certificate links to its subject key and its issuer's signature algorithm. Copies of one certificate, for example in a CA bundle and as its own file, are one component named after the SHA-256 fingerprint of its DER encoding, with an occurrence for each copy. Public keys carry their DER `SubjectPublicKeyInfo` as the value. The key size in bits comes from the modulus for RSA and RSA-PSS and from the parameter `p` for DSA. A DSA key that omits its parameters has no reported size. An encrypted private key keeps its format and occurrence but not a guessed algorithm. Its envelope's protection is reported as `securedBy`: the PBES2, PBES1 or PKCS#12 scheme of a PKCS#8 key with its KDF and cipher, the `DEK-Info` cipher of a legacy PEM key, and the cipher of an OpenSSH key. Algorithms, parameter sets and recognized EC curves use the same Sonar mapper model as code scans. Explicit EC parameters resolve to the same algorithm as a named curve when the curve, generator and order match. Otherwise the report lists `EC` without a curve.
- `scan dir` also reports SecretSifter credential matches by credential type and line, without the matched value. It also reports the TLS and digest settings of OpenSSL configuration files, each in its section, together with the protocols, cipher suites, groups and digests they resolve to. A hybrid group such as `X25519MLKEM768` resolves to both of its algorithms.
- `scan image` resolves a registry tag, digest, or local OCI layout with ORAS Java. For a layout with several named images you can use `./layout:tag` or `./layout@sha256:…`. A platform index defaults to its sole entry or the unique Linux entry for the host CPU. Registry scans first try an anonymous pull. If the registry requires authentication, hides the image, or limits anonymous pulls, the CLI retries with ORAS's configured credentials. Public images such as `nginx` can be scanned without a Docker login. An explicit `http://` reference stays anonymous. [ORAS Java](https://github.com/oras-project/oras-java)

The image scanner applies plain, gzip, or zstd tar layers in manifest order, including replacements, whiteouts, opaque directories, and regular-file hard links. It spools file bodies to temporary storage and gives the directory detectors only the surviving files. Both commands report paths from the scanned root and skip symbolic links, special devices, and files over 4 MiB. Scanning an image needs temporary disk space for layer contents. [OCI layer specification](https://github.com/opencontainers/image-spec/blob/main/layer.md)

For OpenSSH keys protected with `bcrypt`, the key depends directly on `bcrypt_pbkdf`. The round count appears in the KDF's name and `parameterSetIdentifier` when available. For example, an Ed25519 key protected with `aes256-ctr` and 16 rounds references `Ed25519` as its algorithm and `AES-256-CTR` in `securedBy`, and depends on both plus `bcrypt_pbkdf-16`.

## Ignoring files and directories

Every `scan` command accepts `--ignore PATTERN`, which you can repeat. `scan code` and `scan dir` also read a `.cbomkitignore` file at the root of the target, with one pattern per line, and add the `--ignore` patterns to it. The ignore file is never reported itself. Lines that are empty or start with `#` are skipped. An image has no ignore file, so pass its patterns with `--ignore`.

Patterns match the paths the report states, relative to the scanned root, so the same pattern behaves the same for a directory and for an image's final filesystem. A code scan leaves ignored files out before the analyzers see them. The syntax is the one cbomkit-theia uses, so its ignore files keep working. [Theia ignore patterns](https://github.com/cbomkit/cbomkit-theia/blob/v1.3.0/README.md#ignore-files-and-directories)

| Pattern | What it ignores |
| --- | --- |
| `*.pem` | PEM files at any depth. A pattern without a slash matches a name anywhere. |
| `/local.key` | The file `local.key` at the scan root only. A leading `/` or `./` anchors a name. |
| `testdata/` or `testdata/**` | The root `testdata` directory and everything below it, but not `src/testdata/`. A slash anywhere anchors a pattern to the root. |
| `**/testdata/` | Every `testdata` directory and everything below it. |
| `src/*/gen/` | Each `gen` directory one level below `src/`. |
| `docs/*` | The files directly in `docs/`. Its subdirectories are still scanned. |
| `pages/\[id\]/` | The directory named `[id]`. A backslash matches the next character literally. |

`*` and `?` match within one path segment. `**` matches any number of segments when it stands between slashes. `[a-z]`, `[!a]` and `{a,b}` match a class or an alternative. A malformed pattern, such as `[a` or `src/{a,b`, is a usage error with exit code 2, and no report is written. [doublestar syntax](https://github.com/bmatcuk/doublestar#patterns)

Expressions such as `CipherString = DEFAULT` stay in the configuration's settings without a resolved asset. [Open issues](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues)

## Lifecycle phase

`scan dir` omits `metadata.lifecycles` by default. A directory can be a checkout, a build output or part of a running system. When you know which stage the files represent, supply `--phase`:

```sh
cbomkit scan dir ./rootfs --phase post-build -o rootfs.json
cbomkit scan dir /etc --phase operations -o system.json
```

Choose one CycloneDX phase: `design`, `pre-build`, `build`, `post-build`, `operations`, `discovery` or `decommission`. This sets the report metadata for both CycloneDX 1.6 and 1.7. It does not change which files are scanned.

`scan code` always reports `build` and `scan image` always reports `post-build`. Both reject `--phase`. Every report names CBOMkit as its first tool. Code scans also name the Sonar Cryptography Plugin, whose analyzers produced the findings.

## Code layout

The Java packages live under `src/main/java/org/pqca/`. A scan obtains a tree of files, runs the file detectors over each file in a fixed order and collects one CycloneDX report. Code scans pass the same tree to the upstream language analyzers instead.

| Package | Responsibility |
| --- | --- |
| `command` | Picocli scan commands, target arguments and scan options |
| `scan` | Scanner plugin interface and scan request |
| `scan.code` | Language table and one-walk module assignment for the upstream analyzers |
| `scan.directory` | Directory scanner |
| `scan.image` | Image references, manifest selection, layer application, and the final filesystem |
| `files` | File trees, path filters, ignore patterns, and file content read once and classified as text or binary |
| `detect` | Detector interface, per-file findings and claimed lines, and the analyzer that runs the detectors |
| `detect.keys` | Locating, decoding, and mapping keys and certificates |
| `detect.credentials` | SecretSifter adapter, match line recovery, and credential reporting |
| `detect.config` | OpenSSL configuration parsing and TLS setting resolution |
| `detect.mapping` | Algorithm identifier mapping shared by the detectors |
| `output` | Atomic publication of the JSON report in the selected CycloneDX version |

Each detector claims the lines of every finding it reports. A later detector leaves claimed lines alone, so a decoded key block is not reported again as a credential, and a credential is never copied into a configuration setting.

## Tracking work

Open work, including gaps in `sonar-cryptography`, is tracked in [GitHub issues](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues). The label `upstream` marks issues that wait on or adopt an upstream change, and `blocked` those that can't start yet. Code that works around an upstream gap is marked `TODO(sonar-cryptography)` with the upstream issue and the cbomkit-cli issue that removes it. Run `grep -rn 'TODO(sonar-cryptography)' src` to list them.

## Adding a scanner

Implement `org.pqca.scan.ScannerPlugin` in a public class with a public no-argument constructor. Supply a unique command name, a one-line description, a target label, and a `scan(ScanRequest)` method. The request carries the original target string, the absolute, normalized output path, the `--ignore` patterns and the CycloneDX version. Local scanners can call `request.targetDirectory()` to resolve and validate the target, and `request.ignoreIn(directory)` to add the patterns of its `.cbomkitignore`.

Return a CycloneDX `Bom`. Use `request.specVersion()` when mapping version-specific fields. The CLI writes a plain `Bom` in the requested version and rejects a report that declares a different version. If the caller can choose the lifecycle phase, override `acceptsPhase()` to return `true`. `request.phase()` gives the selected phase or `null` when omitted.

Register the fully qualified class name on its own line in `META-INF/services/org.pqca.scan.ScannerPlugin`. For a built-in scanner, add it to the existing service file and rebuild. For a separately packaged scanner, include the service file in its JAR and place the JAR and any additional dependencies in the distribution's `lib/` directory. Run the packaged `cbomkit scan --help` launcher to see the new command. [Plugin interface](src/main/java/org/pqca/scan/ScannerPlugin.java) · [Built-in providers](src/main/resources/META-INF/services/org.pqca.scan.ScannerPlugin)

## SecretSifter coverage baseline

The build verifies the pinned SecretSifter 1.0.0 add-on's SHA-256 and packages its engine and rules in `cbomkit.jar`. The alpha add-on is not published as a library, so its packaging and API can change. Each credential type comes from the rule definition, never from the scanned file. A vendor match inside a reported private-key block is dropped. These results cover seven public Theia fixtures and preserve the comparison with Gitleaks 8.30.1 for dependency upgrades. [Pinned SecretSifter release](https://github.com/OWASP/SecretSifter/releases/tag/zap-v1.0.0) · [Theia fixtures](https://github.com/cbomkit/cbomkit-theia/tree/v1.3.0/testdata/secrets/dir)

| Fixture | SecretSifter 1.0.0 | Gitleaks 8.30.1 |
| --- | --- | --- |
| `jwt/test_jwt.txt` | JWTs on lines 1 and 2 | Same two JWTs |
| `vendors/sendgrid.py` | Vendor and generic rules on line 1 | One SendGrid finding |
| `vendors/datadog.txt` | No findings | Datadog tokens on lines 7, 11, and 37 |
| `rsa/ssh_rsa` | Private key on line 1 | Private key on line 1 |
| `rsa/ssh_rsa.pub`, `generic/uuids.txt`, `vendors/not_okta.txt` | No secret findings | No secret findings |

A directory scan reports a decoded key such as `rsa/ssh_rsa` as a key rather than a credential.

## Verification

`mvn test` runs the unit tests for the file, detector, configuration, and image-reference classes without the packaged CLI. `mvn verify` also runs the packaged CLI against a multi-module, three-language checkout, Theia fixtures, and a two-layer OCI image. It validates reports against the requested CycloneDX schema (1.7 or 1.6) and checks the key, certificate and configuration relationships, evidence locations, path-only DER evidence, and omission of credential values.

With Docker running, use `mvn clean verify -DregistryIT=true` to include a disposable `registry:3.0.0` on a loopback port. The test copies the fixture image, verifies its manifest digest, and compares directory, layout, and registry reports by findings and resolved relationships. It removes the container when the test finishes.
