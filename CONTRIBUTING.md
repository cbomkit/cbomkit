<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing to CBOMkit CLI

Target `main` for CLI pull requests and [`2.x`](https://github.com/cbomkit/cbomkit/tree/2.x) for web app or API fixes. See the [code of conduct](CODE_OF_CONDUCT.md) and [security reporting instructions](SECURITY.md).

## Reporting and triaging CLI issues

[Open an issue](https://github.com/cbomkit/cbomkit/issues/new/choose) to report a bug, request detection of a new format, propose an evaluation policy or suggest another feature. Use synthetic examples and remove secrets from commands, logs and reports. For a new library or API in source code, [request detection in Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography/issues/new?template=02-detection.yml).

The forms apply `3.x` and either `bug` or `enhancement`. When the issue opens, the [labeling workflow](.github/workflows/label-issues.yml) adds labels from the dropdowns. Maintainers can adjust them later and label blank issues manually.

- Choose one primary area: `area:scan` for targets and file selection, `area:detection` for recognizing assets, `area:cbom` for CycloneDX output, `area:eval` for policies and findings, `area:cli` for commands and installation, or `area:ci` for builds and release automation.
- Add any relevant assets: `asset:certificates`, `asset:keys`, `asset:credentials`, `asset:config`, `asset:signatures` or `asset:protocols`. For example, reading a new certificate format and checking certificate expiry both use `asset:certificates`. The first belongs to `area:detection` and the second to `area:eval`.
- Use `maintenance` for internal upkeep, `documentation` for docs and `question` for open questions. Track status, priority and size in GitHub Projects.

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
git clone https://github.com/cbomkit/cbomkit.git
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

Keep `main` on a Maven `-SNAPSHOT` version. A maintainer creates the tag and publishes the release in GitHub.

1. Choose an unused 3.x SemVer without a `v` prefix, for example `3.0.0-beta.4`. Create `release/<version>` from a tested `main` commit. Set the project version in `pom.xml` to `<version>` on that branch, commit and push the branch. Leave the release commit off `main`.
2. Wait for [Build CLI](.github/workflows/build.yml) to pass on the release branch. It checks the version, scans the sample project, Theia fixtures and `docker.io/library/nginx:alpine`, and tests the five bundles. As on `main` pushes, JDK 21’s `jpackage` uses one verified Maven archive for Linux and macOS (x64 and arm64) and Windows (x64).
3. In [GitHub Releases](https://github.com/cbomkit/cbomkit/releases/new), choose **Create new tag** `<version>` and **Target** `release/<version>`. Confirm the branch still points to the tested commit. Add release notes. For a beta or other prerelease, select **Set as a pre-release** and leave the latest stable release in place. Publish manually.
4. Check [Upload CLI release assets](.github/workflows/release.yml). Publication triggers the upload of the five tested archives and SHA-256 files from the successful branch push at the tagged commit. The workflow attaches the pinned `install.sh` last. Check all 11 assets before announcing the release.

Release branch bundles expire after seven days. If necessary, rerun the original **Build CLI** push run for that commit before publishing. If an upload is interrupted, rerun **Upload CLI release assets**. It skips matching files and stops on conflicting assets. Keep the original build for partial uploads, since a rebuild can produce different bytes.

### Verify an installation

Maintain the installer on `main`. Keep [the previous installer URL](https://raw.githubusercontent.com/cbomkit/cbomkit/3.x/install.sh) available for existing users. The stable and beta commands use `jq` to select the highest published 3.x SemVer in their channel. After publishing, rerun the appropriate command to verify the upgrade and check the printed version:

```bash
curl -fsSL https://raw.githubusercontent.com/cbomkit/cbomkit/main/install.sh | bash
curl -fsSL https://raw.githubusercontent.com/cbomkit/cbomkit/main/install.sh | bash -s -- --beta
curl -fsSL https://raw.githubusercontent.com/cbomkit/cbomkit/main/install.sh | bash -s -- --version 3.0.0-beta.1
```

While only 2.x is stable, the first command should stop and suggest `--beta`. Channel selection skips releases until `install.sh` is uploaded. The `--version` command and [installers attached to a release](https://github.com/cbomkit/cbomkit/releases/download/3.0.0-beta.1/install.sh) stay pinned and skip the GitHub API lookup.

### Build a local bundle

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
| `mvn spotless:apply` | Format Java code and update Apache 2.0 headers. Maven also runs this during `validate`. |
| `mvn spotless:check` | Check Java formatting and license headers without editing files. CI runs this before the build. |
| `mvn test` | Run unit, scanner and command tests in the test JVM. |
| `mvn verify` | Also build the distribution, fetch the Theia fixtures and run the integration tests. |
| `mvn clean verify -DregistryIT=true` | Also test a local registry. Requires Docker. |

[Build CLI](.github/workflows/build.yml) runs `mvn -B clean spotless:check test` on pull requests. Pushes to `main` run `verify` with the Betterleaks conformance tests. Release branches and manual builds skip Maven integration tests and keep the distribution and bundle smoke tests.

Use `*Test` for new cases. Test the detector or scanner directly for findings and relationships, and use `Main.commandLine()` for option parsing and exit codes. Reserve `*IT` for checks that need the packaged launcher, isolated process environment or [Theia fixtures](src/test/fixtures/README.md). The packaged tests cover a multi-module checkout, directory scanning and redaction, image scanning followed by policy evaluation, registry authentication, logging and external plugin discovery. The optional registry test starts `registry:3.0.0` on a loopback port, checks the copied image’s manifest digest, compares the directory, layout and registry reports, and removes the container.

Spotless runs Google Java Format (AOSP style) on `src/main/java` and `src/test/java`. It also sorts imports, removes unused imports, formats type annotations and applies the full license header.

Scripts, configuration, documentation and sample sources get short SPDX headers. Spotless skips Java formatting in `src/test/fixtures` because [Checkout](src/test/java/org/pqca/Checkout.java) checks the sample project’s line numbers.

Keep the README focused on getting started. Add related commands to the same [guide](README.md#documentation). Refer to `--help` for options and link to [examples](examples/) and [policies](policies/) to avoid duplication.

When changing runtime dependencies, check `mvn dependency:list -DincludeScope=runtime` against [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). Maven collects the dependency JARs’ license and notice files during `prepare-package`. Add any missing license texts to [META-INF/third-party](src/main/resources/META-INF/third-party/) and update the source links in the notices.

### Betterleaks conformance tests

The build downloads the pinned [Betterleaks rules](https://github.com/betterleaks/betterleaks/blob/v2.0.2/config/betterleaks.toml) and license, checks their SHA-256 digests, and packages them in `cbomkit.jar`. The CLI runs the rules in Java: [RE2J](https://github.com/google/re2j) matches RE2 expressions, [JTokkit](https://github.com/knuddelsgmbh/jtokkit) counts `cl100k_base` tokens for the `tokenRatio` filter, and `scan.file.detect.credentials` evaluates Expr filters.

On pushes to `main`, the workflow exports Betterleaks’ rule tests from the pinned Go sources. They contain realistic-looking tokens, so they stay outside the repository. To run them locally with Go installed:

```sh
work=$(mktemp -d)
git clone --depth 1 --branch v2.0.2 https://github.com/betterleaks/betterleaks.git "$work/betterleaks"
mkdir -p "$work/betterleaks/cmd/export-rule-tests"
cp src/test/betterleaks/export-rule-tests/main.go "$work/betterleaks/cmd/export-rule-tests/"
(cd "$work/betterleaks" && go run ./cmd/export-rule-tests "$work/rule-tests.json")
mvn test -DbetterleaksRuleTests="$work/rule-tests.json"
```

## Code layout

The Java packages live under [`src/main/java/org/pqca/`](src/main/java/org/pqca/). Directory and image scans use [`FileDetectors.create`](src/main/java/org/pqca/scan/file/FileDetectors.java) to configure fresh detectors and post-processors for each scan. Code scans pass the file tree to the language analyzers.

[`FileAnalyzer`](src/main/java/org/pqca/scan/file/detect/FileAnalyzer.java) creates a [`FileContext`](src/main/java/org/pqca/scan/file/detect/FileContext.java) for each file. Each decoded field gets its own context. [`DetectorChain`](src/main/java/org/pqca/scan/file/detect/DetectorChain.java) calls `detect(file, context)` in order. Each [`Detector<C>`](src/main/java/org/pqca/scan/file/detect/Detector.java) checks the file and returns early if it doesn't match. Choose the narrowest context interface for `C`.

Give each detector its own package and keep its parsers and format-specific helpers package-private. Register it in `FileDetectors.create`. Detector packages must stay independent of each other. Put shared key, certificate, and configuration mapping logic in [`scan.file.material`](src/main/java/org/pqca/scan/file/material/).

OpenSSH and OpenPGP use `ArmoredKeyContext` to read `context.armoredBlocks()` and report keys. PEM uses `ArmoredMaterialContext` so it can also report certificates. `FileContext` calls [`ArmoredBlockLocator`](src/main/java/org/pqca/scan/file/detect/ArmoredBlockLocator.java) on first use and shares the blocks and source locations among these detectors. Each detector decodes only the labels it recognizes. DER uses `MaterialContext` for keys and certificates without access to the shared blocks.

JSON Web Keys use `MaterialContext` like PEM and DER. `JsonWebKeyDetector` reports private keys, secret keys and `x5c` certificates with their primary bytes, and public keys with an empty span, since they are not credentials. A key that depends on its `x5c` certificate uses `addCertifiedKey`. `ScanContext` publishes it after the certificates, so its dependency resolves to the merged certificate component.

`WireGuardDetector` uses `KeyContext` and checks the entire configuration before reporting any keys. Each assignment covers only the key value, so a separate credential in a comment remains visible. The detector checks peer values against all private and preshared keys in the configuration before publishing public bytes.

Every file reporting interface takes a [`FindingLocation`](src/main/java/org/pqca/scan/file/detect/FindingLocation.java). Use `wholeFile()`, `line(5)`, `lines(5, 12)` or `ranges(LineRange.of(10, 10), LineRange.of(13, 13))`. Lines are one-based and inclusive. The first range gives the reported position, even if a supporting part occurs earlier. Use `atColumn()` for a zero-based column and [`FileContent.location(location)`](src/main/java/org/pqca/scan/file/detect/FileContent.java) to build mapper evidence. When the primary value's exact position is known, `withPrimaryBytes(start, end)` records its zero-based byte offsets in the original input, with an exclusive end. For material that shares its lines with other text, such as a JSON Web Key in minified JSON, `FileContent.span(start, end)` converts character offsets to the value's lines, column and bytes.

`FileContext` decides how each location affects other detectors. A whole-file key, certificate or store stops detection on that input. Material on whole lines hides credentials that start on them. Material with primary bytes hides only credentials whose captured value lies within those bytes, and both kinds hide their lines from configuration output. Credentials hide all their matched lines from configuration output and leave gaps between ranges available. Trust declarations retain their location without reserving any lines.

Configuration detectors call `addSetting(format, setting, location)` for each directive. Put the directive and its continuation lines in the first range and any section header in a separate range. `FileContext.evaluate()` drops a setting if any contributing line is sensitive. It groups the remaining settings by format before [`ConfigurationMapper`](src/main/java/org/pqca/scan/file/material/ConfigurationMapper.java) resolves their assets.

Decoded Kubernetes values reuse the material detectors registered in `FileDetectors.create`, including WireGuard. All findings point to the enclosing field. The parent context covers only the bytes of that field after a successful match. The decoded input tracks whether to stop detection and needs no separate line coverage.

Once the detectors finish, `FileContext.evaluate()` excludes credentials whose primary match starts inside decoded material. It also suppresses other credentials whose captured bytes fall entirely inside a `private-key` credential. All matched lines still count as sensitive, including supporting parts outside the key. [`ScanContext`](src/main/java/org/pqca/scan/file/detect/ScanContext.java) streams these results and keeps the certificate occurrences and trust declarations needed across files.

After a successful walk, `FileAnalyzer.finish()` calls `process(context)` on each [`ScanPostProcessor`](src/main/java/org/pqca/scan/file/detect/ScanPostProcessor.java) in registration order. The post-processors verify local issuers, mark trust anchors and consult CCADB for membership and missing issuers. The scan context then publishes the enriched certificates and returns the combined metadata.

| Package | Responsibility |
| --- | --- |
| `command` | Picocli commands, targets, and options |
| `eval` | Saved CBOM validation, reference indexing, CEL policy compilation and findings |
| `files` | File trees, path filters, and ignore patterns |
| `scan` | Scanner plugin interface, shared scan options, scan request and metadata |
| `scan.code` | Git metadata, languages, and module assignment for the upstream analyzers |
| `scan.file` | Options and detector registration shared by the directory and image scanners |
| `scan.file.directory` | Directory scanner |
| `scan.file.image` | Image references, manifest selection, layer application, and the final filesystem |
| `scan.file.detect` | File analysis, text or binary classification, detectors, post-processors, and file and scan contexts |
| `scan.file.detect.pem` | PEM keys, certificates, requests, bundles, and OpenSSL trust trailers |
| `scan.file.detect.der` | Binary keys, certificates, requests, and DER/BER bundles |
| `scan.file.detect.openssh` | OpenSSH private keys, authorized keys, SSH certificates, and RFC 4716 public keys |
| `scan.file.detect.openpgp` | Binary and armored OpenPGP key rings |
| `scan.file.detect.wireguard` | WireGuard interface and peer keys |
| `scan.file.detect.keystore` | JKS, JCEKS, and PKCS#12 stores |
| `scan.file.detect.kubernetes` | Embedded values in Kubernetes manifests and kubeconfigs |
| `scan.file.detect.debian` | Trust declarations in Debian's CA configuration |
| `scan.file.detect.credentials` | Betterleaks rules, Expr filters, and credential reporting |
| `scan.file.detect.openssl` | OpenSSL configuration detection and parsing |
| `scan.file.detect.postprocess` | Scan-wide issuer verification, trust anchors, and CCADB lookups |
| `scan.file.material` | Key, algorithm, and configuration mapping, PKCS#8 protection, PKCS#7 bundles, and X.509 certificate mapping, identity, signatures, and trust settings |
| `output` | CBOM generation and JSON publication in the selected CycloneDX version |

### Scan messages

In scanners and detectors, import `org.pqca.CliLogger.LOG` statically. Use `LOG.info("Reading {} layers...", count)` for progress and `LOG.warn(...)` when a scan can continue but results may be incomplete. Keep credentials and scanned content out of messages. Throw on failure so the CLI reports the error once.

The CLI adds `[INFO]`, `[WARN]` or `[ERROR]` to each message. Leave these prefixes out of the message text. The scan command sends progress and warnings to its picocli error writer. `LOG` is silent outside the scan and on worker threads. Commands use picocli’s output writer for results such as evaluation JSON. SLF4J handles dependency logs.

## Maintaining evaluation policies

`PolicyCompiler.compile(policyFile)` uses CEL-Java to turn a YAML policy into a reusable `CompiledPolicy`. `CbomReader` validates the saved JSON and builds a `CbomInventory` that multiple policies can reuse. `CompiledPolicy.evaluate(report)` runs the program for each component. `CelFindingMapper` checks the output type and attaches component identity and evidence to each decision. `Finding` validates field values and keeps a copy of the evidence. `EvaluationResult` derives the overall pass or fail from those findings.

Define each [policy input](docs/evaluation.md#policy-inputs) in `CelEnvironment` with its name, CEL type and runtime value. Resolve shared facts such as [certificate chains](https://github.com/cbomkit/cbomkit/issues/421) once in `CbomInventory` when they become available. Keep decisions such as which algorithms to flag in the policy file.

When upgrading `sonar-cryptography-lib`, check [quantum_safe.yaml](policies/quantum_safe.yaml) against the new mapper names and CycloneDX families. `QuantumSafePolicyTest` covers saved reports and `ImageEvaluationIT` runs the packaged CLI against fresh image scanner output. Bump the policy version when its decisions change. When upgrading CEL-Java, verify that the policy still compiles within the composer and optimizer limits in `PolicyCompiler`.

## Adding a scanner

1. Implement [`ScannerPlugin`](src/main/java/org/pqca/scan/ScannerPlugin.java) in a public class with a public no-argument constructor. Supply a unique command name, a one-line description, a target label, and a `scan(ScanRequest, Consumer<List<INode>>)` method. See the [example scanner](src/test/java/org/pqca/fixture/ExampleScanner.java).
2. For a local scan, call [`request.targetDirectory(PathFilter.ALL)`](src/main/java/org/pqca/scan/ScanRequest.java) or pass a filter with scanner-specific exclusions. The returned `DirectoryTree` applies `.cbomkitignore` and `--ignore` and skips the generated CBOM. Use `tree.root()` for the resolved scan root. For a virtual filesystem, apply `request.ignorePatterns()` to its own paths.
3. Pass batches of `com.ibm.mapper.model.INode` to `findings.accept(nodes)` as you scan. Supply file locations relative to the scan root, including module directories. Return [`ScanMetadata`](src/main/java/org/pqca/scan/ScanMetadata.java) for report properties and tools, or `ScanMetadata.EMPTY` if there are none.
4. Register the fully qualified class name on its own line in `META-INF/services/org.pqca.scan.ScannerPlugin`. For a built-in scanner, update the [existing service file](src/main/resources/META-INF/services/org.pqca.scan.ScannerPlugin) and rebuild. For an external scanner, include the service file in its JAR and put that JAR and any extra dependencies in the development distribution’s `lib/` directory. `jpackage` fixes the classpath when it builds a release bundle.
5. Run `cbomkit scan --help` with the packaged launcher to see the new command.

[`ScanCommand`](src/main/java/org/pqca/command/ScanCommand.java) passes the output path to `ScanRequest` to exclude a previous report from local scans. After the scan succeeds, it passes the destination to [`CbomBuilder.write`](src/main/java/org/pqca/output/CbomBuilder.java). For a direct call:

```java
var request = new ScanRequest(target, patterns, output);
var builder = new CbomBuilder(version).phase(scanner.defaultPhase());
var metadata = scanner.scan(request, builder::add);
builder.tools(metadata.tools()).properties(metadata.properties()).write(output);
```

The builder maps each batch as it arrives, combining occurrences and resolving relationships across batches. Finish sending findings before `scan` returns. If the scan fails, throw an exception so the CLI leaves any previous report intact.

Use `ScanMetadata.of(properties, tools)` to report the tools used during a scan. Each `com.ibm.output.cyclondx.CBOMOptions.Tool` has a name, vendor and optional version. The CLI lists CBOMkit first and adds the supplied tools in order.

Plugins built against `Bom scan(ScanRequest)` must switch to the new method and be rebuilt. The CLI handles `--spec-version` and `--phase` separately from `ScanRequest`. If your scanner uses Sonar Cryptography, pass `findings` directly to `ScannerService.scan(projects, findings)`.

### Scanner options

Each scanner gets fresh [`ScanOptions`](src/main/java/org/pqca/scan/ScanOptions.java) builders for `--output`, `--spec-version`, `--ignore` and `--phase`. Override `configure` to set defaults or add Picocli options. Explicit arguments take precedence over scanner defaults, which take precedence over shared defaults. The first explicit `--ignore` replaces any default pattern. Repeat it to add more patterns.

Override `defaultPhase()` when a lifecycle phase applies to both CLI and direct scans. For example, `code` returns `Phase.BUILD`. A default set on `options.phase()` in `configure` applies only to the CLI.

```java
private final OptionSpec prefix = OptionSpec.builder("--prefix")
        .type(String.class)
        .defaultValue("example:")
        .description("Prepend TEXT to the example rule name.")
        .paramLabel("TEXT")
        .build();

@Override
public void configure(ScanOptions options) {
    options.phase().defaultValue("discovery");
    options.addOption(prefix);
}
```

Keep each `OptionSpec` on the scanner instance. In `scan`, read its resolved value with `String label = prefix.getValue();`. Picocli applies conversions and defaults on each invocation. Directory and image scanners share the definitions for `--confidence`, `--ccadb` and `--trust-store` through [`FileScanOptions`](src/main/java/org/pqca/scan/file/FileScanOptions.java).

If you're updating a plugin that used the old capability flags or scanner-specific `ScanRequest` accessors, move those options into `configure` and rebuild the plugin. `--phase` is now available to every scanner.

## Tracking upstream changes

Use `upstream` for work that depends on a change in another project. If that change blocks progress, add the upstream issue as a **Blocked by** dependency in GitHub. To find temporary workarounds and their issue references, run `git grep -n 'TODO(sonar-cryptography)' -- src`.

The `sonar-cryptography.version` property in [pom.xml](pom.xml) pins `com.ibm:sonar-cryptography-lib` for local and CI builds.
