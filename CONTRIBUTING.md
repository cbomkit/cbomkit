<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing to CBOMkit CLI

Target `3.x` for CLI pull requests. For the web app or API, see [CBOMkit 2.x](https://github.com/cbomkit/cbomkit/tree/2.x). Report bugs and request features in [GitHub Issues](https://github.com/cbomkit/cbomkit/issues). See the [code of conduct](CODE_OF_CONDUCT.md) and [security reporting instructions](SECURITY.md).

## Build from source

Install **JDK 21**, **Maven 3.9 or newer**, and **Git**. Run `mvn -version` to check which JDK Maven uses.

Maven downloads [Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography) from [GitHub Packages](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-apache-maven-registry). Set `GITHUB_ACTOR` to your GitHub username and `GITHUB_TOKEN` to a personal access token (classic) with `read:packages`. Configure the `github` server in `~/.m2/settings.xml`:

```xml
<settings>
  <servers>
    <server>
      <id>github</id>
      <username>${env.GITHUB_ACTOR}</username>
      <password>${env.GITHUB_TOKEN}</password>
    </server>
  </servers>
</settings>
```

Build the CLI and add the development launcher to your current shell’s `PATH`:

```sh
git clone --branch 3.x https://github.com/cbomkit/cbomkit.git
cd cbomkit
mvn package
export PATH="$PWD/target/cbomkit-dist/cbomkit:$PATH"
cbomkit scan --help
```

The development launcher uses `JAVA_HOME` when set. Keep it alongside `cbomkit.jar` and `lib/`.

### Custom language builds

The published library includes Java, Python, and C#. To add Go and C/C++, build the [standalone library](https://github.com/cbomkit/sonar-cryptography/tree/main/sonar-cryptography-lib) and the CLI with the same local Maven repository. This example reads the library version from [pom.xml](pom.xml) and uses a separate repository because the custom and published JARs have the same version. Run it from the CLI checkout:

```sh
work=$(mktemp -d)
version=$(mvn -q help:evaluate -Dexpression=sonar-cryptography.version -DforceStdout)
git clone --depth 1 --branch "$version" https://github.com/cbomkit/sonar-cryptography.git "$work/sonar-cryptography"
mvn -Dmaven.repo.local="$work/repository" -f "$work/sonar-cryptography/pom.xml" \
  -Psonar-cryptography-lib,assemble,java,python,csharp,go,cpp \
  -pl sonar-cryptography-lib -am -DskipTests clean install
mvn -Dmaven.repo.local="$work/repository" clean verify
target/cbomkit-dist/cbomkit/cbomkit scan code --help
```

`assemble` includes only the languages you list. For example, `-Psonar-cryptography-lib,assemble,cpp` builds a C/C++-only library. The `go` profile bundles the SSAL-licensed SonarGo analyzer for local use.

If you already installed a custom library under a different version, select it with `mvn -Dsonar-cryptography.version="$CUSTOM_VERSION" clean verify`.

## Release bundles

The [Build CLI workflow](.github/workflows/build.yml) verifies pull requests against `3.x`. Run `bash scripts/test-install.sh` with `jq` to test release selection and upgrades offline. On pushes to `3.x` and `3.*` tags, the workflow also runs JDK 21’s `jpackage` on Linux and macOS (x64 and arm64) and Windows (x64) using the same Maven archive. Each runner installs and reinstalls its bundle and scans the sample project.

To prepare a release, push a SemVer tag (for example `3.0.0-beta.2`) at the tested `3.x` commit. Tag builds scan the sample project, Theia fixtures and `docker.io/library/nginx:alpine` with the unpacked distribution. After all platforms pass, the workflow creates a draft with a tag-specific `install.sh`, the archives and their SHA-256 checksums. Check the notes, assets and prerelease flag before publishing. A tag with a prerelease suffix must be marked as a prerelease and leaves the latest stable release in place.

Keep `3.x/install.sh` available at the URL below when changing the default branch. The stable and beta commands use `jq` to select the highest published 3.x SemVer in their channel. After publishing, rerun the appropriate command to verify the upgrade and check the printed version:

```bash
curl -fsSL https://raw.githubusercontent.com/cbomkit/cbomkit/3.x/install.sh | bash
curl -fsSL https://raw.githubusercontent.com/cbomkit/cbomkit/3.x/install.sh | bash -s -- --beta
curl -fsSL https://raw.githubusercontent.com/cbomkit/cbomkit/3.x/install.sh | bash -s -- --version 3.0.0-beta.1
```

While only 2.x is stable, the first command should stop and suggest `--beta`. The `--version` command and [installers attached to a release](https://github.com/cbomkit/cbomkit/releases/download/3.0.0-beta.1/install.sh) stay pinned and skip the GitHub API lookup.

To build and test a bundle locally after `mvn package`, put JDK 21’s `jpackage` on `PATH` and run:

```bash
bash scripts/package.sh
(
  export HOME="$PWD/target/test home"
  bash install.sh target/release
  "$HOME/.local/bin/cbomkit" scan --help
)
```

`target/release/` contains `cbomkit-<os>-<arch>.tar.gz` and its `.sha256` file. The installer keeps the app image and its runtime under `~/.local/lib/cbomkit/` and exposes the command in `~/.local/bin/`.

## Development

Run these commands from the repository root with JDK 21:

| Command | What it does |
| --- | --- |
| `mvn spotless:apply` | Add or update Apache 2.0 headers. Maven also runs this during `validate`. |
| `mvn spotless:check` | Check headers without editing files. CI runs this before the build. |
| `mvn test` | Run the unit tests without packaging the CLI. |
| `mvn verify` | Build the distribution and run unit and integration tests. |
| `mvn clean verify -DregistryIT=true` | Also test a local registry. Requires Docker. |

The integration tests run the packaged CLI against a multi-module checkout, [Theia fixtures](src/test/fixtures/README.md), and a two-layer OCI image. They check findings for the bundled languages and rejection of omitted languages, both CycloneDX schemas, asset relationships, evidence locations, and the omission of credential values. The optional registry test starts `registry:3.0.0` on a loopback port, copies the fixture image, checks its manifest digest, compares the directory, layout, and registry reports, and removes the container.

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
| `eval` | Saved CBOM validation, reference indexing, CEL policy compilation and findings |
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

## Maintaining evaluation policies

`PolicyLoader` uses CEL-Java’s YAML parser and policy compiler. The compiler composes variables, conditions and outputs into one program. `PolicyEvaluator` runs it for each component. `Finding` validates the returned decision and attaches evidence. `Evaluation` derives the overall pass or fail from those findings.

Keep the [policy inputs](docs/evaluation.md#policy-inputs) in `CbomContext.bindings` and `PolicyLoader.environment` in sync. Resolve shared facts such as [certificate chains](https://github.com/cbomkit/cbomkit/issues/421) once in `CbomContext` when they become available. Keep decisions such as which algorithms to flag in the policy file.

When upgrading `sonar-cryptography-lib`, check [quantum_safe.yaml](policies/quantum_safe.yaml) against the new mapper names and CycloneDX families. `QuantumSafePolicyTest` covers saved reports and `EvalIT` runs the packaged CLI against fresh scanner output. Bump the policy version when its decisions change. When upgrading CEL-Java, verify that the policy still compiles within the composer and optimizer limits in `PolicyLoader`.

## Adding a scanner

1. Implement [`ScannerPlugin`](src/main/java/org/pqca/scan/ScannerPlugin.java) in a public class with a public no-argument constructor. Supply a unique command name, a one-line description, a target label, and a `scan(ScanRequest)` method. See the [example scanner](src/test/java/org/pqca/fixture/ExampleScanner.java).
2. Use [`ScanRequest`](src/main/java/org/pqca/scan/ScanRequest.java) for the original target, absolute output path, ignore patterns, and CycloneDX version. Local scanners can call `targetDirectory()` to validate the directory and `ignoreIn(directory)` to include `.cbomkitignore`.
3. Return a CycloneDX `Bom`. Use `request.specVersion()` for version-specific fields. The CLI writes a plain `Bom` in the requested version and rejects a report that declares a different version.
4. Register the fully qualified class name on its own line in `META-INF/services/org.pqca.scan.ScannerPlugin`. For a built-in scanner, update the [existing service file](src/main/resources/META-INF/services/org.pqca.scan.ScannerPlugin) and rebuild. For an external scanner, include the service file in its JAR and put that JAR and any extra dependencies in the development distribution’s `lib/` directory. `jpackage` fixes the classpath when it builds a release bundle.
5. Run `cbomkit scan --help` with the packaged launcher to see the new command.

Override these methods to expose scanner-specific options:

| Return `true` from | Option | Request accessor |
| --- | --- | --- |
| `acceptsPhase()` | `--phase` | `phase()` returns `null` when omitted. |
| `acceptsLanguages()` | `--language` | `languages()` defaults to all bundled languages. |
| `reportsCredentials()` | `--confidence` | `confidence()` defaults to `MEDIUM`. |

## Tracking upstream changes

The `upstream` issue label marks work that depends on an upstream change. The `blocked` label marks work that cannot start yet. To find temporary workarounds and their issue references, run `git grep -n 'TODO(sonar-cryptography)' -- src`.

The `sonar-cryptography.version` property in [pom.xml](pom.xml) pins `com.ibm:sonar-cryptography-lib` for local and CI builds.
