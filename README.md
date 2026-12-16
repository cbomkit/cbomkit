<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# CBOMkit 3.x

[![Build CLI](https://github.com/cbomkit/cbomkit/actions/workflows/build.yml/badge.svg?branch=3.x)](https://github.com/cbomkit/cbomkit/actions/workflows/build.yml?query=branch%3A3.x)
[![Apache License 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE.txt)

CBOMkit scans source code, directories, and container images for cryptographic assets. Each scan writes a [Cryptography Bill of Materials (CBOM)](https://cyclonedx.org/capabilities/cbom/) in CycloneDX JSON.

**This is the 3.x development branch.** See the [migration guide](docs/migration.md) for CBOMkit 2.x, Theia and CBOMkit Action, and [#412](https://github.com/cbomkit/cbomkit/issues/412) for release progress. The [2.x branch](https://github.com/cbomkit/cbomkit/tree/2.x#quick-start) contains the web app, API, database and deployment instructions.

## Features

- Find cryptographic algorithms in Java, Python, and C# with [Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography). [Custom builds](CONTRIBUTING.md#custom-language-builds) can also scan Go and C/C++.
- Identify certificates, keys, and OpenSSL settings in local files and container images.
- Locate credentials such as API tokens and passwords without including their values in the report.
- Trace relationships between assets, such as a certificate, its public key, and its signature algorithm.

## Installation

To try the current branch, [build from source](CONTRIBUTING.md#build-from-source). For a published [3.x release](https://github.com/cbomkit/cbomkit/releases), download and run **its** `install.sh`. Each installer fetches the bundles for its own tag, including prereleases. For example, after the first beta is published:

```bash
curl -fsSL https://github.com/cbomkit/cbomkit/releases/download/3.0.0-beta.1/install.sh -o cbomkit-install.sh
bash cbomkit-install.sh
```

The [installer](install.sh) selects the bundle for **Linux or macOS** (x64 and arm64) or **Windows** (x64, Git Bash), verifies its SHA-256 checksum and installs `cbomkit` in `~/.local/bin`. Each bundle includes Java 21. If that directory isn’t on your `PATH`, run this line and add it to your shell profile:

```sh
export PATH="$HOME/.local/bin:$PATH"
```

Run `cbomkit scan --help` to check the installation. To upgrade, use the installer from the new release.

## Usage

```text
cbomkit scan <code|dir|image> <target> -o <file> [options]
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

Use `dir` to find cryptographic material stored in files, even in a source checkout. The confidence threshold applies only to credential findings.

### Scan a container image

```sh
cbomkit scan image docker.io/library/nginx:alpine -o image.cbom.json
cbomkit scan image ./oci-layout -o layout.cbom.json
```

Use a registry tag, digest, or local OCI image layout. Include the registry and repository path so the reference also works on hosts that reject ambiguous short names. The CLI applies the image layers and scans the files that remain. It needs temporary disk space for the layers and runs without a Docker daemon.

### Options

| Option | Commands | Description |
| --- | --- | --- |
| `-o`, `--output FILE` | All | **Required.** Write the JSON report to `FILE`. |
| `--spec-version VERSION` | All | CycloneDX `1.7` (default) or `1.6`. |
| `--ignore PATTERN` | All | Exclude matching paths. Repeat for additional patterns. |
| `--language LANGUAGE` | `code` | Select a bundled language: `java`, `python`, `csharp`, `go`, or `cpp` (C and C++). Repeat to combine languages. |
| `--confidence LEVEL` | `dir`, `image` | Minimum credential confidence: `low`, `medium` (default), or `high`. |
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

### Output and exit codes

| Code | Meaning |
| --- | --- |
| `0` | The scan wrote a report, even if it found no assets, or the CLI displayed help. |
| `1` | The scan failed or the CLI could not write the report. |
| `2` | Invalid arguments or ignore patterns. |

A successful scan replaces the output file. A failed scan preserves the previous report. See the [scanner reference](docs/scanning.md) for supported formats, detection limits, and report fields.

## Development and contributing

Source builds use [Sonar Cryptography 2.0.0](https://github.com/cbomkit/sonar-cryptography/releases/tag/2.0.0). [Configure Maven for GitHub Packages](CONTRIBUTING.md#build-from-source) before running the build.

Run `mvn test` for unit tests or `mvn verify` to include the packaged CLI integration tests. See the [contributor guide](CONTRIBUTING.md) for Spotless, optional tests, and adding a scanner. Report bugs and request features in [GitHub Issues](https://github.com/cbomkit/cbomkit/issues).

## License

CBOMkit CLI is licensed under the [Apache License 2.0](LICENSE.txt). Third-party code and data retain their own licenses. See [Third-party notices](THIRD-PARTY-NOTICES.txt) for attributions and source links. The distribution includes both files, and `cbomkit.jar` contains the license texts under `META-INF/licenses/` and `META-INF/third-party/`.
