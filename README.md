<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# CBOMkit

[![Build CLI](https://github.com/cbomkit/cbomkit/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/cbomkit/cbomkit/actions/workflows/build.yml?query=branch%3Amain)
[![Apache License 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE.txt)

CBOMkit scans source code, directories, and container images for cryptographic assets. Each scan writes a [Cryptography Bill of Materials (CBOM)](https://cyclonedx.org/capabilities/cbom/) in CycloneDX JSON.

> [!NOTE]
> The **CBOMkit 3.x CLI is in beta**. For the stable web app and API, follow the [2.x quick start](https://github.com/cbomkit/cbomkit/tree/2.x#quick-start). See the [migration guide](docs/migration.md) to try the CLI alongside an existing deployment.

## Features

- Find cryptographic algorithms in Java, Python, and C# with [Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography). [Custom builds](CONTRIBUTING.md#custom-language-builds) can also scan Go and C/C++.
- Identify certificates, keys, and OpenSSL settings in local files and container images.
- Locate credentials such as API tokens and passwords without including their values in the report.
- Trace relationships between assets, such as a certificate, its public key, and its signature algorithm.
- Check a saved CBOM against a local [CEL policy](docs/evaluation.md) and use the result in CI.

## Installation

Use Bash or Zsh on **Linux or macOS** (x64 or arm64), or Git Bash on **Windows** (x64). The installer requires [jq](https://jqlang.org/download/).

Install or upgrade to the latest CLI beta:

```bash
curl -fsSL https://raw.githubusercontent.com/cbomkit/cbomkit/main/install.sh | bash -s -- --beta
```

The installer verifies the bundle’s SHA-256 checksum and installs `cbomkit` in `~/.local/bin`. Java 21 is included. If the installer adds that directory to your Bash or Zsh profile, open a new terminal.

Run `cbomkit scan --help` to check the installation.

## Usage

Choose a target and an output file:

```sh
cbomkit scan code . -o code.cbom.json
cbomkit scan dir ./rootfs -o directory.cbom.json
cbomkit scan image docker.io/library/nginx:alpine -o image.cbom.json
```

Use `code` to find cryptography in application logic and `dir` to find material stored in files. Add `--help` to any command for options and defaults.

**Try it** from the repository root with the [sample project](src/test/fixtures/checkout):

```sh
cbomkit scan code ./src/test/fixtures/checkout -o cbom.json
```

Open `cbom.json` and look for `SHA-256`. Under `evidence.occurrences`, you’ll find both `first/src/Hash.java` and `python/keys.py`.

### Evaluate a saved CBOM

With a [source build](CONTRIBUTING.md#build-from-source), check the [example report](examples/assessment.cdx.json) against the [MD5 policy](policies/no-md5.yaml):

```sh
cbomkit eval examples/assessment.cdx.json --policy policies/no-md5.yaml
```

Expect one violation at `src/Hash.java:7` and exit code `3`.

### Output and exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan succeeded, evaluation found no violations, or the CLI displayed help. |
| `1` | Scan, evaluation or I/O failed, including an invalid CBOM or policy, or a directory or image scan that examined no files. |
| `2` | Invalid arguments or ignore patterns. |
| `3` | Evaluation completed with at least one policy violation. |

A successful scan replaces the output file. A failed scan preserves the previous report.

For directory and image scans, use [`--show-skipped`](docs/scanning.md#scan-coverage-and-ci) to print skipped paths and reasons on stderr.

## Documentation

**Guides:** [Scanning](docs/scanning.md) · [Policies](docs/evaluation.md) · [Migration to 3.x](docs/migration.md)

**Reference:** [Detection and limits](docs/reference/detection.md) · [Reading a CBOM](docs/reference/reports.md)

## Development and contributing

See the [contributor guide](CONTRIBUTING.md) for build instructions, tests and adding a scanner. Report bugs and request features in [GitHub Issues](https://github.com/cbomkit/cbomkit/issues).

## License

CBOMkit CLI is licensed under the [Apache License 2.0](LICENSE.txt). Third-party code and data retain their own licenses. See [Third-party notices](THIRD-PARTY-NOTICES.txt) for attributions and source links. The distribution includes both files, and `cbomkit.jar` contains the license texts under `META-INF/licenses/` and `META-INF/third-party/`.
