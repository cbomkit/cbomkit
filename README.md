# CBOMkit CLI

A standalone Java 21 proof of concept for creating a CycloneDX JSON cryptography bill of materials. Each invocation scans one target and writes one report at `-o`. The default is CycloneDX 1.7.

## Build and run

Use Maven 3.9 or newer with JDK 21. Check `mvn -version` to see which Java installation Maven uses. The CLI currently builds against an unreleased `com.ibm:sonar-cryptography-lib:2.0.0-SNAPSHOT` from your local Maven repository. Install it from a checkout of `cbomkit/sonar-cryptography` at `main` with `mvn -Psonar-cryptography-lib -pl sonar-cryptography-lib -am -DskipTests install`. Switch `sonar-cryptography.version` in `pom.xml` to the first release that includes the upstream changes listed in [#1](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues/1) once it is published to GitHub Packages. That registry needs a Maven server with the ID `github` and package-read credentials. [GitHub Packages Maven setup](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-apache-maven-registry) · [Upstream build workflow](https://github.com/cbomkit/sonar-cryptography/blob/main/.github/workflows/maven-publish.yml)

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

- `scan code` analyzes Java, Python, and C# code in one local checkout. You can [select source languages](#choosing-source-languages) with `--language`. The scanner groups files under the nearest module recognized by the upstream indexers and includes loose files. An asset found in several languages appears as one component with every occurrence. Evidence paths are relative to the checkout. The command can scan unbuilt Java code. Available bytecode and dependency jars in the checkout can improve Java type resolution. [Upstream analyzers](https://github.com/cbomkit/sonar-cryptography/tree/main/sonar-cryptography-lib)
- `scan dir` reports X.509 certificates and public and private keys in PEM, OpenSSH and binary DER files. It also reports each certificate in a PKCS#7 bundle such as a `.p7b`, in binary DER or BER form and in PEM blocks labelled `PKCS7`, `CMS` or `CERTIFICATE`. A bundle is recognized by its structure, whatever the file is called. A text finding records the path and opening line. A binary DER finding records only the path. Each key links to its algorithm, and each certificate links to its subject key and its issuer's signature algorithm. Copies of one certificate, for example in a CA bundle and as its own file, are one component named after the SHA-256 fingerprint of its DER encoding, with an occurrence for each copy. Public keys carry their DER `SubjectPublicKeyInfo` as the value. The key size in bits comes from the modulus for RSA and RSA-PSS and from the parameter `p` for DSA. A DSA key that omits its parameters has no reported size. An encrypted private key keeps its format and occurrence but not a guessed algorithm. Its envelope's protection is reported as `securedBy`: the PBES2, PBES1 or PKCS#12 scheme of a PKCS#8 key with its KDF and cipher, the `DEK-Info` cipher of a legacy PEM key, and the cipher of an OpenSSH key. Algorithms, parameter sets and recognized EC curves use the same Sonar mapper model as code scans. Explicit EC parameters resolve to the same algorithm as a named curve when the curve, generator and order match. Otherwise the report lists `EC` without a curve.
- `scan dir` also reports credentials such as API tokens, passwords and private keys, by the name of the rule that found them and the line, without the matched value. See [Detecting credentials](#detecting-credentials). It also reports the TLS and digest settings of OpenSSL configuration files, each in its section, together with the protocols, cipher suites, groups and digests they resolve to. A hybrid group such as `X25519MLKEM768` resolves to both of its algorithms.
- `scan image` resolves a registry tag, digest, or local OCI layout with ORAS Java. For a layout with several named images you can use `./layout:tag` or `./layout@sha256:…`. A platform index defaults to its sole entry or the unique Linux entry for the host CPU. Registry scans first try an anonymous pull. If the registry requires authentication, hides the image, or limits anonymous pulls, the CLI retries with ORAS's configured credentials. Public images such as `nginx` can be scanned without a Docker login. An explicit `http://` reference stays anonymous. [ORAS Java](https://github.com/oras-project/oras-java)

The image scanner applies plain, gzip, or zstd tar layers in manifest order, including replacements, whiteouts, opaque directories, and regular-file hard links. It spools file bodies to temporary storage and gives the directory detectors only the surviving files. Both commands report paths from the scanned root and skip symbolic links, special devices, and files over 4 MiB. Scanning an image needs temporary disk space for layer contents. [OCI layer specification](https://github.com/opencontainers/image-spec/blob/main/layer.md)

`scan dir` and `scan image` also recognize PEM blocks in single-line strings with `\n` or `\r\n` escapes, such as a JSON `private_key` value. A decoded key is reported at the line and column of its `BEGIN` marker, and its line is skipped by credential detection.

Both commands read ASCII-armored OpenPGP public and private key blocks and binary key rings. Each primary key and subkey has its own component with its algorithm, size and, for elliptic curves, the curve name. Armored keys record the block's opening line. Binary keys record only the path.

For a passphrase-protected OpenPGP key, the CLI reads the public algorithm, protection cipher and string-to-key (S2K) parameters without decrypting the key. `securedBy` names the cipher. Each key depends directly on its own KDF. For example, `OpenPGP-S2K-Iterated-Salted-SHA-256-65536-octets` hashes 65,536 octets, while `Argon2id-65536-3-4` uses 65,536 KiB of memory, three passes and four lanes.

For OpenSSH keys protected with `bcrypt`, the key depends directly on `bcrypt_pbkdf`. The round count appears in the KDF's name and `parameterSetIdentifier` when available. For example, an Ed25519 key protected with `aes256-ctr` and 16 rounds references `Ed25519` as its algorithm and `AES-256-CTR` in `securedBy`, and depends on both plus `bcrypt_pbkdf-16`.

## Choosing source languages

`scan code` scans all supported languages by default. To index and analyze only a subset, pass `--language` once per language: `java`, `python`, or `csharp` (C#). Repeating a name scans that language only once. Both `.cbomkitignore` and `--ignore` apply to the selected sources.

```sh
cbomkit scan code ./checkout --language csharp -o csharp.json
cbomkit scan code ./checkout --language java --language python -o code.json
```

When migrating from [CBOMkit Action](https://github.com/cbomkit/cbomkit-action/tree/v2.4.0#scanning-options), replace each entry in `CBOMKIT_LANGUAGES` with a separate `--language` option. The second command corresponds to `CBOMKIT_LANGUAGES=java,python` and writes one `code.json` for both languages. An empty or unsupported name exits with status 2 before scanning or replacing the report.

## Git metadata for source scans

Run `cbomkit scan code ./checkout -o code.json` locally or in CI. The CLI looks for a Git worktree starting at `./checkout`, including its parent directories. It reads local refs and configuration with JGit, without fetching anything. The single report uses the same `metadata.properties` names in CycloneDX 1.6 and 1.7 that [CBOMkit reads on upload](https://github.com/cbomkit/cbomkit/blob/fb3e4163a1c2ba8287b430d9628b1ae3fead7c83/src/main/java/com/ibm/usecases/database/commands/handler/StoreCBOMCommandHandler.java#L81-L90):

| Property | Value |
| --- | --- |
| `gitUrl` | The `origin` URL without user information, query or fragment. HTTP(S), SSH (including `git@host:owner/repo.git`) and Git URLs are supported. For github.com, gitlab.com and bitbucket.org without an explicit port, the CLI uses the HTTPS repository page so the viewer can link to source lines. |
| `revision` | The checked-out branch. For detached `HEAD`, use a matching GitHub Actions ref first, then a local tag if exactly one points at the commit. |
| `commit` | The full commit ID at `HEAD`. |

In GitHub Actions, run the same command after checkout:

```yaml
- uses: actions/checkout@v7
- run: cbomkit scan code . -o code.json
```

The CLI uses `GITHUB_SERVER_URL` and `GITHUB_REPOSITORY` to form the repository URL and `GITHUB_REF_NAME` to name a detached revision. `GITHUB_SHA` must match `HEAD`, and a configured `origin` must identify the same repository (ignoring transport and a `.git` suffix). Otherwise the checkout alone supplies the values. An attached branch always takes precedence. For an archive without Git data, the CLI accepts the workflow URL, ref and commit only when the target is `GITHUB_WORKSPACE` itself.

Unknown properties are omitted. A missing remote, detached `HEAD` or non-Git directory does not prevent scanning. `scan dir` and `scan image` never inherit Git metadata.

## Detecting credentials

`scan dir` and `scan image` find credentials with the rules of Betterleaks 2.0.2, the successor to Gitleaks. The build downloads the pinned `config/betterleaks.toml`, verifies its SHA-256, and packages it with Betterleaks' license in `cbomkit.jar`. The CLI runs the rules in Java: RE2J matches their RE2 regexes as Go does, JTokkit counts the cl100k_base tokens behind the `tokenRatio` filter, and `detect.credentials` evaluates their Expr filters. [Betterleaks](https://github.com/betterleaks/betterleaks) · [Pinned rules](https://github.com/betterleaks/betterleaks/blob/v2.0.2/config/betterleaks.toml) · [RE2J](https://github.com/google/re2j) · [JTokkit](https://github.com/knuddelsgmbh/jtokkit)

A credential component is named after the rule, for example `credential@jwt` or `credential@generic-password`, and records the file and the line where the rule's match begins. The report never contains the matched value. A key the key detector decodes is reported as a key, not as a `private-key` credential, and a vendor pattern inside a reported private key is dropped.

Betterleaks rates each finding `low`, `medium` or `high`. Vendor rules such as `sendgrid-api-token` are mostly `high`. The generic password and API-key rules rate each match by its context, for example a username nearby. `--confidence LEVEL` drops findings below `LEVEL` before more specific matches suppress overlapping ones. For example, at the default `medium`, a low-confidence password cannot hide a medium-confidence API key on the same line.

```sh
cbomkit scan dir ./checkout -o dir.json                   # medium and high
cbomkit scan dir ./checkout --confidence low -o all.json  # all confidence levels
cbomkit scan dir ./checkout --confidence high -o high.json
```

The initial comparison in [#31](https://github.com/n1ckl0sk0rtge/cbomkit-cli/pull/31) measured each `--confidence` level on three corpora: 1,893 Betterleaks rule tests as files, GitHub's public secret-scanning fixtures with 49 labelled secret lines, and the 2,344 tracked files of `cbomkit/sonar-cryptography`, which held one real credential. [GitHub fixtures](https://github.com/advanced-security/secret-scanning-custom-patterns)

| `--confidence` | Rule tests: found | Rule tests: false alarms | GitHub: found | GitHub: other lines | sonar-cryptography: lines |
| --- | --- | --- | --- | --- | --- |
| `low` | 100% of 1,054 | 170 of 839 | 29 | 24 | 27 |
| `medium` (default) | 97% | 59 | 18 | 16 | 8 |
| `high` | 87% | 41 | 12 | 5 | 6 |

Of 504 pinned rules, 410 can report credentials and 8 run only as optional parts. For example, `aws-access-token` reports the access key ID even without a secret key. A matching `aws-secret-access-key` within five lines suppresses an overlapping generic API-key finding without producing a second credential.

The CLI skips 86 rules:

- 36 rules that require another match nearby, such as `azure-ad-client-secret` with its tenant and client IDs, and 43 other component-only rules ([#35](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues/35)).
- 7 rules limited to some file names, such as `pkcs12-file` and `kubernetes-secret-yaml` ([#34](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues/34)).

In the initial comparison the CLI made no extra findings on those three corpora. Results can differ on other files. Betterleaks scans fragments of about 100 KB, while the CLI evaluates a whole file of up to 4 MiB at once. That can change the context a filter sees. Betterleaks also scans decoded base64, hex, percent and Unicode escapes. The CLI scans the text as written, so it misses a JWT that appears only in base64-encoded text. A scan never makes network calls to validate credentials.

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
| `scan.code` | Git metadata, language table and one-walk module assignment for the upstream analyzers |
| `scan.directory` | Directory scanner |
| `scan.image` | Image references, manifest selection, layer application, and the final filesystem |
| `files` | File trees, path filters, ignore patterns, and file content read once and classified as text or binary |
| `detect` | Detector interface, per-file findings and claimed lines, and the analyzer that runs the detectors |
| `detect.keys` | Locating, decoding, and mapping keys and certificates |
| `detect.credentials` | Betterleaks' rule engine, its Expr filter subset, and credential reporting |
| `detect.config` | OpenSSL configuration parsing and TLS setting resolution |
| `detect.mapping` | Algorithm identifier mapping shared by the detectors |
| `output` | Atomic publication of the JSON report in the selected CycloneDX version |

Each detector claims the lines of every finding it reports. A later detector leaves claimed lines alone, so a decoded key block is not reported again as a credential, and a credential is never copied into a configuration setting.

## Tracking work

Open work, including gaps in `sonar-cryptography`, is tracked in [GitHub issues](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues). The label `upstream` marks issues that wait on or adopt an upstream change, and `blocked` those that can't start yet. Code that works around an upstream gap is marked `TODO(sonar-cryptography)` with the upstream issue and the cbomkit-cli issue that removes it. Run `grep -rn 'TODO(sonar-cryptography)' src` to list them.

## Adding a scanner

Implement `org.pqca.scan.ScannerPlugin` in a public class with a public no-argument constructor. Supply a unique command name, a one-line description, a target label, and a `scan(ScanRequest)` method. The request carries the original target string, the absolute, normalized output path, the `--ignore` patterns and the CycloneDX version. Local scanners can call `request.targetDirectory()` to resolve and validate the target, and `request.ignoreIn(directory)` to add the patterns of its `.cbomkitignore`.

Return a CycloneDX `Bom`. Use `request.specVersion()` when mapping version-specific fields. The CLI writes a plain `Bom` in the requested version and rejects a report that declares a different version. If the caller can choose the lifecycle phase, override `acceptsPhase()` to return `true`. `request.phase()` gives the selected phase or `null` when omitted. Source scanners can override `acceptsLanguages()` to return `true` and use `request.languages()` to get the selected languages or all supported languages by default.

Register the fully qualified class name on its own line in `META-INF/services/org.pqca.scan.ScannerPlugin`. For a built-in scanner, add it to the existing service file and rebuild. For a separately packaged scanner, include the service file in its JAR and place the JAR and any additional dependencies in the distribution's `lib/` directory. Run the packaged `cbomkit scan --help` launcher to see the new command. [Plugin interface](src/main/java/org/pqca/scan/ScannerPlugin.java) · [Built-in providers](src/main/resources/META-INF/services/org.pqca.scan.ScannerPlugin)

## Verification

`mvn test` runs the unit tests for the file, detector, credential engine, configuration, and image-reference classes without the packaged CLI. `mvn verify` also runs the packaged CLI against a multi-module, three-language checkout, Theia fixtures, and a two-layer OCI image. It validates reports against the requested CycloneDX schema (1.7 or 1.6) and checks the key, certificate and configuration relationships, evidence locations, path-only DER evidence, and omission of credential values.

`-DbetterleaksRuleTests=FILE` also replays Betterleaks' own rule tests against the credential engine, for every rule it runs. The tests live in Betterleaks' Go sources and hold realistic-looking tokens, so they are not in this repository. The `Build` workflow exports them from the pinned tag with `src/test/betterleaks/export-rule-tests/main.go` and passes the file to `mvn verify`. To run them locally, export them from a Betterleaks checkout at the pinned tag:

```sh
git clone --depth 1 --branch v2.0.2 https://github.com/betterleaks/betterleaks.git /tmp/betterleaks
mkdir -p /tmp/betterleaks/cmd/export-rule-tests
cp src/test/betterleaks/export-rule-tests/main.go /tmp/betterleaks/cmd/export-rule-tests/
(cd /tmp/betterleaks && go run ./cmd/export-rule-tests /tmp/rule-tests.json)
mvn verify -DbetterleaksRuleTests=/tmp/rule-tests.json
```

With Docker running, use `mvn clean verify -DregistryIT=true` to include a disposable `registry:3.0.0` on a loopback port. The test copies the fixture image, verifies its manifest digest, and compares directory, layout, and registry reports by findings and resolved relationships. It removes the container when the test finishes.
