<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# CBOMkit

[![Build CLI](https://github.com/cbomkit/cbomkit/actions/workflows/build.yml/badge.svg?branch=3.x)](https://github.com/cbomkit/cbomkit/actions/workflows/build.yml?query=branch%3A3.x)
[![Apache License 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE.txt)

CBOMkit scans source code, directories, and container images for cryptographic assets. Each scan writes a [Cryptography Bill of Materials (CBOM)](https://cyclonedx.org/capabilities/cbom/) in CycloneDX JSON.

## Features

- Find cryptographic algorithms in Java, Python, and C# with [Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography). [Custom builds](CONTRIBUTING.md#custom-language-builds) can also scan Go and C/C++.
- Identify certificates, keys, and OpenSSL settings in local files and container images.
- Locate credentials such as API tokens and passwords without including their values in the report.
- Trace relationships between assets, such as a certificate, its public key, and its signature algorithm.
- Check a saved CBOM against a local [CEL policy](docs/evaluation.md) and use the result in CI.

## Installation

Use Bash or Zsh on **Linux or macOS** (x64 or arm64), or Git Bash on **Windows** (x64). The installer requires [jq](https://jqlang.org/download/).

Run this command to install or upgrade to the latest stable CLI.[^beta]

```bash
curl -fsSL https://raw.githubusercontent.com/cbomkit/cbomkit/3.x/install.sh | bash
```

The installer verifies the bundle’s SHA-256 checksum and installs `cbomkit` in `~/.local/bin`. Java 21 is included. If the installer adds that directory to your Bash or Zsh profile, open a new terminal.

Run `cbomkit scan --help` to check the installation.

[^beta]: If no stable CLI release is available yet, the installer prompts you to rerun the command with `--beta`.

## Usage

```text
cbomkit scan <code|dir|image> <target> -o <file> [options]
cbomkit eval <report.json> --policy <file.yaml>
```

**Try it** from the repository root with the [sample project](src/test/fixtures/checkout):

```sh
cbomkit scan code ./src/test/fixtures/checkout -o cbom.json
```

Open `cbom.json` and look for `SHA-256`. Under `evidence.occurrences`, you’ll find both `first/src/Hash.java` and `python/keys.py`.

### Scan source code

```sh
cbomkit scan code . -o code.cbom.json
cbomkit scan code . --language java --language python -o selected.cbom.json
```

By default, `code` scans all languages bundled with your CLI. Run `cbomkit scan code --help` to list them. Building a Java project first can improve type resolution. When Git metadata is available, the report includes the repository URL, revision, and commit.

### Scan a directory

```sh
cbomkit scan dir ./rootfs --phase post-build -o directory.cbom.json
cbomkit scan dir . --confidence high --spec-version 1.6 -o files.cbom.json
```

Use `dir` to find cryptographic material stored in files, including [key stores](docs/scanning.md#key-stores) and [Kubernetes manifests](docs/scanning.md#certificates-and-keys), even in a source checkout. Directory and image scans [verify issuer links and identify trust anchors and public CAs](docs/scanning.md#certificate-issuers-and-trust) offline. The confidence threshold applies only to credential findings.

### Scan a container image

```sh
cbomkit scan image docker.io/library/nginx:alpine -o image.cbom.json
cbomkit scan image ./oci-layout -o layout.cbom.json
```

Use a registry tag, digest, or local OCI image layout. Include the registry and repository path so the reference also works on hosts that reject ambiguous short names. The CLI applies the image layers and scans the files that remain. It needs temporary disk space for the layers and runs without a Docker daemon.

### Enrich an existing BOM

```sh
cbomkit scan dir ./rootfs --bom software.json -o enriched.json
cbomkit scan image ./oci-layout --bom software.json -o image.enriched.json
```

Use an unsigned CycloneDX 1.6 or 1.7 JSON BOM for the same target. The CLI
keeps its specification version, serial number (if present), components and
dependency graph. It increments the BOM revision, updates the timestamp and
adds the scan findings. An explicit `--spec-version` must match the input.

Use a separate output path. Directory scans exclude both report paths.
The CLI validates the enriched report before replacing the output. It rejects
duplicate `bom-ref` values and signed input documents. It does not infer
which application uses a finding. For repeat scans, start with the original
SBOM to avoid accumulating findings from earlier runs.

### Identify shipped Java dependencies

```sh
cbomkit scan dir ./release --bom software.json --identify-jars -o inventory.json
cbomkit scan image ./oci-layout --bom software.json --identify-jars -o image.inventory.json
```

Use a runtime SBOM for the same release. This opt-in pilot records each visible
JAR as a file component with its path, SHA-256 when available and matching
evidence. The existing software dependency graph stays intact. See
[JAR identification](docs/scanning.md#jar-identification) for matching rules
and limits.

### Scan options

| Option | Commands | Description |
| --- | --- | --- |
| `-o`, `--output FILE` | All | **Required.** Write the JSON report to `FILE`. |
| `--identify-jars` | `dir`, `image` | Match shipped Java archives against the input SBOM. Requires `--bom`. |
| `--bom FILE` | `dir`, `image` | Enrich an existing CycloneDX JSON BOM. |
| `--spec-version VERSION` | All | CycloneDX `1.7` (default) or `1.6`. |
| `--ignore PATTERN` | All | Exclude matching paths. Repeat for additional patterns. |
| `--language LANGUAGE` | `code` | Select a bundled language: `java`, `python`, `csharp`, `go`, or `cpp` (C and C++). Repeat to combine languages. |
| `--confidence LEVEL` | `dir`, `image` | Minimum credential confidence: `low`, `medium` (default), or `high`. |
| `--trust-store PATH` | `dir`, `image` | Treat a certificate file or directory inside the scan root as a [trust source](docs/scanning.md#trust-store-locations). Repeat for additional paths. |
| `--ccadb FILE` | `dir`, `image` | Use a [local CA snapshot](docs/scanning.md#refreshing-the-ccadb-snapshot) instead of the bundled one. |
| `--phase PHASE` | `dir` | Set the [lifecycle phase](docs/scanning.md#lifecycle-phase). Omitted by default. |
| `-h`, `--help` | All | Show command help, for example `cbomkit scan image --help`. |

### Ignore files and directories

For `code` and `dir`, put a `.cbomkitignore` file at the scan root. It uses the same [pattern syntax as CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia#ignore-files-and-directories). This example skips the root `testdata` directory, any `node_modules` directory, and temporary files at any depth:

```gitignore
testdata/
**/node_modules/
*.tmp
```

Use one `--ignore` per pattern to add exclusions for a single scan. Image scans use only these flags.

```sh
cbomkit scan image docker.io/library/nginx:alpine --ignore 'usr/share/doc/' --ignore '*.tmp' -o image.cbom.json
```

### Evaluate a saved CBOM

Use a [source build](CONTRIBUTING.md#build-from-source) for `eval`. From the repository root, try the [example report](examples/assessment.cdx.json):

```sh
cbomkit eval examples/assessment.cdx.json --policy policies/no-md5.yaml
```

The [policy](policies/no-md5.yaml) uses [CEL-Java's YAML policy format](https://github.com/cel-expr/cel-java/tree/v0.16.0/policy). For each component, `aggregate` collects every matching `output`. Both `condition` and `output` are [Common Expression Language](https://cel.dev/) (CEL) expressions. The policy supplies a rule ID and message; CBOMkit adds the component reference and evidence.

```yaml
name: no-md5@1
rule:
  aggregate:
    - condition: >-
        component.?cryptoProperties.assetType.orValue('') == 'algorithm'
        && component.name == 'MD5'
      output: >-
        {'rule': 'md5', 'message': 'MD5 is not collision resistant.'}
```

The example exits **3** and prints one JSON document to stdout:

```json
{
  "policy": "no-md5",
  "version": "1",
  "passed": false,
  "findings": [{
    "rule": "md5",
    "severity": "violation",
    "message": "MD5 is not collision resistant.",
    "bom-ref": "digest",
    "name": "MD5",
    "occurrences": [{"location": "src/Hash.java", "line": 7}]
  }]
}
```

Use the same command with any saved CycloneDX 1.6 or 1.7 JSON report from `scan code`, `scan dir` or `scan image`. To check [quantum readiness](policies/quantum_safe.yaml) on the same inventory, run:

```sh
cbomkit eval examples/assessment.cdx.json --policy policies/quantum_safe.yaml > findings.json
```

Evaluation runs locally, reads the report without changing it and needs no access to the original target. See the [policy reference](docs/evaluation.md) for rule variables, severity, unknown results and migration from Rego.

### Output and exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan succeeded, evaluation found no violations, or the CLI displayed help. |
| `1` | Scan, evaluation or I/O failed, including an invalid CBOM or policy. |
| `2` | Invalid arguments or ignore patterns. |
| `3` | Evaluation completed with at least one policy violation. |

A successful scan replaces the output file. A failed scan preserves the previous report. See the [scanner reference](docs/scanning.md) for supported formats, detection limits, and report fields.

## Development and contributing

[Configure Maven for GitHub Packages](CONTRIBUTING.md#build-from-source) to download the Sonar Cryptography version specified in [pom.xml](pom.xml).

Run `mvn test` for unit tests or `mvn verify` to include the packaged CLI integration tests. See the [contributor guide](CONTRIBUTING.md) for Spotless, optional tests, and adding a scanner. Report bugs and request features in [GitHub Issues](https://github.com/cbomkit/cbomkit/issues).

## License

CBOMkit CLI is licensed under the [Apache License 2.0](LICENSE.txt). Third-party code and data retain their own licenses. See [Third-party notices](THIRD-PARTY-NOTICES.txt) for attributions and source links. The distribution includes both files, and `cbomkit.jar` contains the license texts under `META-INF/licenses/` and `META-INF/third-party/`.
