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
- Apply a local [CEL policy](docs/evaluation.md) to a saved CBOM, including [certificate and key migration checks](#certificate-and-key-migration).

## Installation

Paste this line into Bash or Zsh on **Linux or macOS** (x64 or arm64), or Git Bash on **Windows** (x64):

```bash
curl -fsSL https://github.com/cbomkit/cbomkit/releases/download/3.0.0-beta.1/install.sh | bash
```

The installer verifies the bundle’s SHA-256 checksum and installs `cbomkit` in `~/.local/bin`. Java 21 is included. If the installer adds that directory to your Bash or Zsh profile, open a new terminal.

Run `cbomkit scan --help` to check the installation. To upgrade, use the installer from the new release.

## Usage

```text
cbomkit scan <code|dir|image> <target> -o <file> [options]
cbomkit eval <report.json> --policy <file.yaml> [--as-of DATE] [--exceptions FILE] [--format FORMAT]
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

Use `dir` to find cryptographic material stored in files, including [key stores](docs/scanning.md#key-stores) and [Kubernetes manifests](docs/scanning.md#certificates-and-keys), even in a source checkout. The confidence threshold applies only to credential findings.

### Scan a container image

```sh
cbomkit scan image docker.io/library/nginx:alpine -o image.cbom.json
cbomkit scan image ./oci-layout -o layout.cbom.json
```

Use a registry tag, digest, or local OCI image layout. Include the registry and repository path so the reference also works on hosts that reject ambiguous short names. The CLI applies the image layers and scans the files that remain. It needs temporary disk space for the layers and runs without a Docker daemon.

### Scan options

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

### Certificate and key migration

#### P-256 CA migration

The [P-256 CA migration policy](policies/p256-ca-migration.yaml) finds P-256 CA keys and the certificates that depend on them. Try it on a [P-384 root, P-256 intermediate and P-384 leaf](examples/migration.cdx.json):

```sh
cbomkit eval examples/migration.cdx.json --policy policies/p256-ca-migration.yaml --as-of 2029-12-31
```

The intermediate triggers `ca-key`. The leaf triggers `chain-ca-key` and `expires-after-effective`. All three are warnings (exit 0). Change `--as-of` to `2030-01-01` to see violations (exit 3). The dates are examples. The CLI takes deadlines from the policy and defaults `--as-of` to today in UTC.

For a smaller policy, save this as `chain.yaml` and use `--policy chain.yaml` on the same report. `chain` contains the issuers in order, starting with the immediate issuer. The policy sets the severity using `asOf`.

```yaml
name: check-issuers@1
rule:
  variables:
    - name: matchesCA
      expression: chain.exists(i, i.ca && i.?curve.orValue('') == 'secp256r1')
  match:
    - condition: variables.matchesCA
      output: >-
        {'rule': 'chain-ca-key', 'message': 'A CA in the chain uses P-256.',
         'severity': asOf < '2030-01-01' ? 'warning' : 'violation'}
    - condition: >-
        size(certificate) > 0 && (!chainResolved ||
          chain.exists(i, !i.caKnown || (i.ca && i.?algorithm.orValue('') == '')))
      output: >-
        {'rule': 'chain-ca-key', 'result': 'unresolved', 'message': 'Check the issuer chain.'}
```

To customize the [complete policy](policies/p256-ca-migration.yaml), edit the expressions in `rule.variables` or change the conditions and outputs in `rule.aggregate`. For example, set `publicOnly` to `expression: "true"` to limit both CA checks to public CAs. Bump the version in `name` (for example, `p256-ca-migration@2`) and rerun `eval` on the saved report.

| Rule ID | What the example policy checks |
| --- | --- |
| `ca-key` | CA certificate whose own key uses `caCurve` (`secp256r1`, also called P-256). Set `caIssuedAfter` to a date to limit it to CAs issued on later UTC dates. |
| `chain-ca-key` | Certificate with a CA using `caCurve` anywhere in its chain, including the root. Both CA checks use `effective` for severity. |
| `expires-after-effective` | Reuses the `chainMatch` condition and checks whether the certificate expires after midnight UTC on `effective`. |

Use CycloneDX **1.7** for CA flags, usages and fingerprints. Chain checks follow issuer links in the saved report and use its public CA metadata, including a verified public issuer recorded when the issuer certificate was absent. When an incomplete chain or missing key information prevents a decision, the policy reports `result: unresolved` with the rule’s current severity. See [evaluation inputs](docs/evaluation.md#policy-inputs).

#### Certificate and key checks

Run the [other four checks](policies/certificate-and-key-checks.yaml) independently. This example reports the 2048-bit RSA key in `keys/public.der` and exits 3:

```sh
cbomkit eval examples/assessment.cdx.json --policy policies/certificate-and-key-checks.yaml
```

| Rule ID | What the example policy checks |
| --- | --- |
| `signing-key` | Key using `signingAlgorithm` (Ed25519) identified by an issuer link, key usage, extended key usage, signing context or a `.pem` path under `tokens/`. Edit the CEL path expression for your layout. |
| `key` | RSA key smaller than `minRsaBits` (3072), including standalone keys. |
| `client-auth-public` | Certificate with `clientAuth` in extended key usage and a public CA in its chain. |
| `validity` | Certificate issued after the UTC date `issuedAfter` and valid longer than `maxDays` × 24 hours. |

#### Approved exceptions

Pass `--exceptions exceptions.yaml` with any CEL policy. Each entry needs a rule ID, a reason, an exclusive expiry date and exactly one of `certificateSha256`, `publicKeySha256` (64 hex digits) or `path` (slash-separated glob). For example:

```yaml
exceptions:
  - rule: ca-key
    certificateSha256: "0000000000000000000000000000000000000000000000000000000000000001"
    reason: Replacement scheduled for the next maintenance window
    expires: 2030-02-01
  - rule: chain-ca-key
    path: "certs/**/*.pem"
    reason: Staged rollout
    expires: 2030-01-15
```

`certificateSha256` accepts the SHA-256 from `certificateProperties.fingerprint` or the whole-certificate digest in `certificate@id:…`. `publicKeySha256` matches the reported public key fingerprint on the key or a certificate using it. A path approval covers only matching occurrences. Each rule needs its own approval, including derived expiry findings. `bom-ref` changes between scans and cannot be an exception selector.

The result lists approvals as `accepted`, `expired` or `unmatched`. Only accepted entries suppress findings. On the expiry date the finding counts again. JSON includes each entry’s reason, selector, expiry and matching findings.

#### Evaluation formats

`--format json` (default) writes the complete result. `--format sarif` writes SARIF 2.1.0, with one alert per evidence location and its line when known. `--format markdown` groups findings by rule and severity for CI summaries. All formats go to stdout and use the same exit codes.

```sh
cbomkit eval examples/migration.cdx.json --policy policies/p256-ca-migration.yaml --format sarif > findings.sarif
cbomkit eval examples/migration.cdx.json --policy policies/p256-ca-migration.yaml --format markdown > summary.md
```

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
