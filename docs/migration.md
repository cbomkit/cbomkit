<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Moving to CBOMkit 3.x

The `cbomkit` command scans one target and writes one CycloneDX JSON report. Use `--spec-version 1.6` if a consumer cannot yet read the default 1.7. Put each report outside the directory you are scanning.

```sh
cbomkit scan code ./checkout -o code.json
cbomkit scan dir ./rootfs -o dir.json
cbomkit scan image docker.io/library/nginx:alpine -o image.json
```

See [installation and CLI options](https://github.com/cbomkit/cbomkit/tree/3.x#installation). When reporting a [migration problem](https://github.com/cbomkit/cbomkit/issues/new), include the version, command, platform and expected result. Use a small synthetic example instead of uploading credentials or private material.

## From CBOMkit 2.x

For a Git scan, clone the repository and check out the revision you want before running `scan code`. For a PURL, resolve the package to its source repository and revision first, or use the 2.x resolver. Building Java modules before scanning makes compiled classes available for type resolution.

```sh
git clone --branch 3.x https://github.com/cbomkit/cbomkit.git checkout
cbomkit scan code ./checkout --language java -o code.json
```

For local compliance checks, run `cbomkit eval code.json --policy policies/quantum_safe.yaml` from a 3.x source build. The [CEL policy guide](evaluation.md) describes how the example differs from the 2.x Rego policy.

Use the [2.x deployment instructions](https://github.com/cbomkit/cbomkit/tree/2.x#quick-start) for the web viewer, Git and PURL input, REST and WebSocket APIs, database-backed inventory and OPA integration. Running the CLI does not read, migrate or delete stored reports. You can open a CLI report through **Upload a CBOM** in the 2.x viewer. For a 2.x deployment upgrade, follow the [database migration guide](https://github.com/cbomkit/cbomkit/blob/2.x/docs/DATABASE_MIGRATIONS.md).

## From CBOMkit Theia

| Theia | CBOMkit 3.x |
| --- | --- |
| `cbomkit-theia dir ./rootfs > dir.json` | `cbomkit scan dir ./rootfs -o dir.json` |
| `cbomkit-theia image docker.io/library/nginx:alpine > image.json` | `cbomkit scan image docker.io/library/nginx:alpine -o image.json` |
| `--ignore 'testdata/,**/node_modules/'` | `--ignore 'testdata/' --ignore '**/node_modules/'` |
| `--plugins` or YAML configuration | All detectors run. [Detector selection](https://github.com/cbomkit/cbomkit/issues/418) is deferred. Use CLI options and a root `.cbomkitignore` for directory and source scans. Images accept `--ignore` only. |
| `--bom input.json` | `cbomkit scan dir ./rootfs --bom input.json -o enriched.json` (also available for `scan image`). See [BOM enrichment](../README.md#enrich-an-existing-bom). |
| `java.security` checks | Keep Theia for [evaluating JDK restrictions](https://github.com/cbomkit/cbomkit/issues/417). |

`scan image` accepts a registry reference or a local OCI layout directory, for example `cbomkit scan image ./layout -o layout.json`. Export daemon-only images to a layout first. Unpack an OCI archive or convert a Docker archive into a layout. There is no direct Singularity SIF input.

### What changes in a report

The [Theia v1.3.0 fixtures](https://github.com/cbomkit/cbomkit-theia/tree/v1.3.0/testdata) were combined into one directory and one OCI layout (77 files). In the December 16, 2026 comparison, both tools found all five certificate and 15 post-quantum key fixtures. The following differences matter when comparing inventories or setting build thresholds:

- **Credentials:** at `medium`, the CLI found 25 non-key credential lines in `secrets/` (excluding `rsa/`) and Theia found 23. Ten matched by line and rule after normalizing line numbers. The CLI reported additional passwords, URI credentials and Grafana keys; Theia reported additional generic API keys, Datadog placeholders and a Sentry token. Lowering `--confidence` is not an exact reproduction of Theia.
- **OpenSSL:** the CLI records `CipherString = DEFAULT` literally. Theia expanded it into 38 suites on the test host; those suites depend on the host OpenSSL installation.
- **Evidence:** CLI paths are relative to the scanned root, text lines start at 1 and binary findings may omit lines. Theia numbered JWT lines from 0. The CLI skips symlinks and groups copies of a certificate as occurrences of one component.
- **Image:** on `docker.io/library/nginx@sha256:a8fb18930226142341addf4d27fec1a9960d21391d1240e3ece1a2b694624ec8` (Linux arm64), both tools found 118 certificate identities (compared by public key and validity interval) and 137 distinct public keys. The CLI reported 236 certificate occurrences versus Theia’s 1,062 including linked paths.

These are fixture results, not general detection rates. See the [scanner reference](https://github.com/cbomkit/cbomkit/blob/3.x/docs/scanning.md) for detector coverage and limits.

## From CBOMkit Action

Run `cbomkit` after checkout and any build steps. Replace `CBOMKIT_LANGUAGES=java,python` with two `--language` flags. Omitting the flags scans every bundled language. Replace regex exclusions with [path globs](https://github.com/cbomkit/cbomkit/tree/3.x#ignore-files-and-directories).

```yaml
steps:
  - uses: actions/checkout@v7
  - name: Install CBOMkit 3.0.0-beta.2
    shell: bash
    run: |
      curl -fsSL https://github.com/cbomkit/cbomkit/releases/download/3.0.0-beta.2/install.sh -o "$RUNNER_TEMP/cbomkit-install.sh"
      bash "$RUNNER_TEMP/cbomkit-install.sh"
      echo "$HOME/.local/bin" >> "$GITHUB_PATH"
  - run: cbomkit scan code . --language java --language python -o cbom.json
  - uses: actions/upload-artifact@v7
    with:
      name: CBOM
      path: cbom.json
```

The CLI consolidates modules and languages into one report. Instead of the Action’s `steps.cbom.outputs.pattern`, pass the exact `-o` path to the upload step. The CLI records `gitUrl`, `revision` and `commit` when known, using the scanned checkout and matching GitHub Actions metadata. It does not upload or store the report itself.

## Transition timeline

During the transition, `main` continues to serve 2.x and CLI development takes place on `3.x`. Follow [the release tracker](https://github.com/cbomkit/cbomkit/issues/412) for the 2.x support period and Theia retirement dates.
