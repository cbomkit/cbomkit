<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing to CBOMkit CLI

Follow the [build instructions](README.md#build-from-source) to install the Sonar Cryptography snapshot and build the CLI. Report bugs and request features in [GitHub Issues](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues).

## Development

Run these commands from the repository root with JDK 21:

| Command | What it does |
| --- | --- |
| `mvn spotless:apply` | Add or update Apache 2.0 headers. Maven also runs this during `validate`. |
| `mvn spotless:check` | Check headers without editing files. CI runs this before the build. |
| `mvn test` | Run the unit tests without packaging the CLI. |
| `mvn verify` | Build the distribution and run unit and integration tests. |
| `mvn clean verify -DregistryIT=true` | Also test a local registry. Requires Docker. |

The integration tests run the packaged CLI against a multi-module, three-language checkout, [Theia fixtures](src/test/fixtures/README.md), and a two-layer OCI image. They validate both CycloneDX schemas, asset relationships, evidence locations, and the omission of credential values. The optional registry test starts `registry:3.0.0` on a loopback port, copies the fixture image, checks its manifest digest, compares the directory, layout, and registry reports, and removes the container.

Spotless uses the full license header for Java application and test code and short SPDX headers for scripts, configuration, documentation, and sample sources. The sample project’s line numbers are part of the evidence assertions in [PackagedCliIT](src/test/java/org/pqca/PackagedCliIT.java).

When changing runtime dependencies, check `mvn dependency:list -DincludeScope=runtime` against [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). Maven collects the dependency JARs’ license and notice files during `prepare-package`. Add any missing license texts to [META-INF/third-party](src/main/resources/META-INF/third-party/) and update the source links in the notices.

### Betterleaks conformance tests

The build downloads the pinned [Betterleaks rules](https://github.com/betterleaks/betterleaks/blob/v2.0.2/config/betterleaks.toml) and license, checks their SHA-256 digests, and packages them in `cbomkit.jar`. The CLI runs the rules in Java: [RE2J](https://github.com/google/re2j) matches RE2 expressions, [JTokkit](https://github.com/knuddelsgmbh/jtokkit) counts `cl100k_base` tokens for the `tokenRatio` filter, and `detect.credentials` evaluates Expr filters.

The [Build workflow](.github/workflows/build.yml) also replays Betterleaks’ rule tests. They contain realistic-looking tokens, so the workflow exports them from the pinned Go sources at test time. To run them locally with Go installed:

```sh
work=$(mktemp -d)
git clone --depth 1 --branch v2.0.2 https://github.com/betterleaks/betterleaks.git "$work/betterleaks"
mkdir -p "$work/betterleaks/cmd/export-rule-tests"
cp src/test/betterleaks/export-rule-tests/main.go "$work/betterleaks/cmd/export-rule-tests/"
(cd "$work/betterleaks" && go run ./cmd/export-rule-tests "$work/rule-tests.json")
mvn verify -DbetterleaksRuleTests="$work/rule-tests.json"
```

## Code layout

The Java packages live under [`src/main/java/org/pqca/`](src/main/java/org/pqca/). Directory and image scans run the file detectors in order. Each detector claims the lines it reports so that later detectors skip them. This keeps a decoded key from appearing again as a credential and a credential from being copied into a configuration setting. Code scans pass the file tree to the language analyzers instead.

| Package | Responsibility |
| --- | --- |
| `command` | Picocli commands, targets, and options |
| `scan` | Scanner plugin interface and scan request |
| `scan.code` | Git metadata, languages, and module assignment for the upstream analyzers |
| `scan.directory` | Directory scanner |
| `scan.image` | Image references, manifest selection, layer application, and the final filesystem |
| `files` | File trees, path filters, ignore patterns, and text or binary classification |
| `detect` | Detector interface, per-file findings, claimed lines, and analyzer |
| `detect.keys` | Key and certificate decoding and mapping |
| `detect.credentials` | Betterleaks rules, Expr filters, and credential reporting |
| `detect.config` | OpenSSL configuration parsing and TLS setting resolution |
| `detect.mapping` | Shared algorithm identifier mapping |
| `output` | Publication of the JSON report in the selected CycloneDX version |

## Adding a scanner

1. Implement [`ScannerPlugin`](src/main/java/org/pqca/scan/ScannerPlugin.java) in a public class with a public no-argument constructor. Supply a unique command name, a one-line description, a target label, and a `scan(ScanRequest)` method. See the [example scanner](src/test/java/org/pqca/fixture/ExampleScanner.java).
2. Use [`ScanRequest`](src/main/java/org/pqca/scan/ScanRequest.java) for the original target, absolute output path, ignore patterns, and CycloneDX version. Local scanners can call `targetDirectory()` to validate the directory and `ignoreIn(directory)` to include `.cbomkitignore`.
3. Return a CycloneDX `Bom`. Use `request.specVersion()` for version-specific fields. The CLI writes a plain `Bom` in the requested version and rejects a report that declares a different version.
4. Register the fully qualified class name on its own line in `META-INF/services/org.pqca.scan.ScannerPlugin`. For a built-in scanner, update the [existing service file](src/main/resources/META-INF/services/org.pqca.scan.ScannerPlugin) and rebuild. For an external scanner, include the service file in its JAR and put that JAR and any extra dependencies in the distribution’s `lib/` directory.
5. Run `cbomkit scan --help` with the packaged launcher to see the new command.

Override these methods to expose scanner-specific options:

| Return `true` from | Option | Request accessor |
| --- | --- | --- |
| `acceptsPhase()` | `--phase` | `phase()` returns `null` when omitted. |
| `acceptsLanguages()` | `--language` | `languages()` defaults to all supported languages. |
| `reportsCredentials()` | `--confidence` | `confidence()` defaults to `MEDIUM`. |

## Tracking upstream changes

The `upstream` issue label marks work that depends on an upstream change. The `blocked` label marks work that cannot start yet. To find temporary workarounds and their issue references, run `git grep -n 'TODO(sonar-cryptography)' -- src`.

The CLI currently uses `com.ibm:sonar-cryptography-lib:2.0.0-SNAPSHOT`. [Issue #1](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues/1) tracks switching `sonar-cryptography.version` in [pom.xml](pom.xml) to the first release that includes the required changes. [GitHub Packages](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-apache-maven-registry) requires a Maven server with ID `github` and package-read credentials.
