<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# CBOMkit CLI

[![Build](https://github.com/n1ckl0sk0rtge/cbomkit-cli/actions/workflows/build.yml/badge.svg)](https://github.com/n1ckl0sk0rtge/cbomkit-cli/actions/workflows/build.yml)
[![Apache License 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE.txt)

CBOMkit CLI scans source code, directories, and container images for cryptographic assets. Each scan writes a [Cryptography Bill of Materials (CBOM)](https://cyclonedx.org/capabilities/cbom/) in CycloneDX JSON. Open the report in [CBOMkit](https://github.com/cbomkit/cbomkit) to explore the assets and where they occur.

## Features

- Find cryptographic algorithms in Java, Python, and C# with [Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography).
- Identify certificates, keys, and OpenSSL settings in local files and container images.
- Locate credentials such as API tokens and passwords without including their values in the report.
- Trace relationships between assets, such as a certificate, its public key, and its signature algorithm.

## Installation

### Build from source

Install **JDK 21**, **Maven 3.9 or newer**, and **Git**. Run `mvn -version` to check which JDK Maven uses.

This proof of concept depends on an [unreleased version of Sonar Cryptography](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues/1). Install the library in your local Maven repository first:

```sh
git clone --depth 1 https://github.com/cbomkit/sonar-cryptography.git
mvn -f sonar-cryptography/pom.xml -Psonar-cryptography-lib \
  -pl sonar-cryptography-lib -am -DskipTests install
```

Build the CLI and add the launcher to your current shell’s `PATH`:

```sh
git clone https://github.com/n1ckl0sk0rtge/cbomkit-cli.git
cd cbomkit-cli
mvn package
export PATH="$PWD/target/cbomkit-dist/cbomkit:$PATH"
cbomkit scan --help
```

### Install from a built archive

Copy `target/cbomkit-dist.tar.gz` to any machine with Java 21. From the directory containing the archive, run:

```sh
tar -xzf cbomkit-dist.tar.gz
export PATH="$PWD/cbomkit:$PATH"
```

Keep the launcher, `cbomkit.jar`, and `lib/` together. The launcher uses `JAVA_HOME` when set. You can also run `java -jar cbomkit.jar scan --help` from the unpacked directory.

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

By default, `code` scans all supported languages in a local checkout. Building a Java project first can improve type resolution. When Git metadata is available, the report includes the repository URL, revision, and commit.

### Scan a directory

```sh
cbomkit scan dir ./rootfs --phase post-build -o directory.cbom.json
cbomkit scan dir . --confidence high --spec-version 1.6 -o files.cbom.json
```

Use `dir` to find cryptographic material stored in files, even in a source checkout. The confidence threshold applies only to credential findings.

### Scan a container image

```sh
cbomkit scan image nginx:alpine -o image.cbom.json
cbomkit scan image ./oci-layout -o layout.cbom.json
```

Use a registry tag, digest, or local OCI image layout. The CLI applies the image layers and scans the files that remain. It needs temporary disk space for the layers and runs without a Docker daemon.

### Options

| Option | Commands | Description |
| --- | --- | --- |
| `-o`, `--output FILE` | All | **Required.** Write the JSON report to `FILE`. |
| `--spec-version VERSION` | All | CycloneDX `1.7` (default) or `1.6`. |
| `--ignore PATTERN` | All | Exclude matching paths. Repeat for additional patterns. |
| `--language LANGUAGE` | `code` | Select `java`, `python`, or `csharp`. Repeat to combine languages. |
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
cbomkit scan image nginx:alpine --ignore 'usr/share/doc/' --ignore '*.tmp' -o image.cbom.json
```

### Output and exit codes

| Code | Meaning |
| --- | --- |
| `0` | The scan wrote a report, even if it found no assets, or the CLI displayed help. |
| `1` | The scan failed or the CLI could not write the report. |
| `2` | Invalid arguments or ignore patterns. |

A successful scan replaces the output file. A failed scan preserves the previous report. See the [scanner reference](docs/scanning.md) for supported formats, detection limits, and report fields.

## Development and contributing

Run `mvn test` for unit tests or `mvn verify` to include the packaged CLI integration tests. See the [contributor guide](CONTRIBUTING.md) for Spotless, optional tests, and adding a scanner. Report bugs and request features in [GitHub Issues](https://github.com/n1ckl0sk0rtge/cbomkit-cli/issues).

## License

CBOMkit CLI is licensed under the [Apache License 2.0](LICENSE.txt). Third-party code and data retain their own licenses. See [Third-party notices](THIRD-PARTY-NOTICES.txt) for attributions and source links. The distribution includes both files, and `cbomkit.jar` contains the license texts under `META-INF/licenses/` and `META-INF/third-party/`.
