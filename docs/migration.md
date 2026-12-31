<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Moving to CBOMkit 3.x

[Install the CLI](../README.md#installation) and choose a [scan target](scanning.md). Follow the [release tracker](https://github.com/cbomkit/cbomkit/issues/412) for updates on 2.x support and Theia deprecation.

## From a 3.0 beta

Run the [stable installer](../README.md#installation) to upgrade in place. Remove `--beta` from scripts that track the latest release. For a reproducible CI build, [pin the installer to 3.0.0](#from-cbomkit-action).

`scan dir` and `scan image` now exit with code `1` if they examine no files. A scan that examines files and finds no cryptography still succeeds. Check the exit code before evaluating a report, since a failed scan leaves the previous file in place. See [scan coverage and CI](scanning.md#scan-coverage-and-ci) for `--fail-on-partial` and `--show-skipped`.

## From CBOMkit 2.x

Clone the repository and check out the desired revision before scanning. For a PURL, resolve the package to its repository and revision first, or use the 2.x resolver.

```sh
git clone https://github.com/cbomkit/cbomkit.git checkout
cbomkit scan code ./checkout -o code.json
```

The CLI leaves stored reports untouched. Open a CLI report with **Upload a CBOM** in the 2.x viewer. Use [`--spec-version 1.6`](reference/reports.md#cyclonedx-version) for older consumers.

Keep the [2.x deployment](https://github.com/cbomkit/cbomkit/tree/2.x#quick-start) for the web viewer, REST and WebSocket APIs, database inventory and OPA integration. For deployment upgrades, follow the [database migration guide](https://github.com/cbomkit/cbomkit/blob/2.x/docs/DATABASE_MIGRATIONS.md).

Local [policy evaluation](evaluation.md) uses CEL and needs no OPA service. Use `component` for `some component in input.components` and `bom` for the full input. Compare the [2.x Rego policy](https://github.com/cbomkit/cbomkit/blob/ff9cf99eb/opa/quantum_safe.rego) with the [3.x quantum readiness check](evaluation.md#quantum-readiness).

## From CBOMkit Theia

| Theia | CBOMkit 3.x |
| --- | --- |
| `cbomkit-theia dir ./rootfs > dir.json` | `cbomkit scan dir ./rootfs -o dir.json` |
| `cbomkit-theia image docker.io/library/nginx:alpine > image.json` | `cbomkit scan image docker.io/library/nginx:alpine -o image.json` |
| `--ignore 'testdata/,**/node_modules/'` | `--ignore 'testdata/' --ignore '**/node_modules/'` |
| `--plugins` or YAML configuration | All [detectors](reference/detection.md) run. Use CLI options and [path exclusions](scanning.md#ignoring-files-and-directories). |
| `--bom` and `java.security` | Keep Theia for enriching an existing BOM or [checking JDK restrictions](https://github.com/cbomkit/cbomkit/issues/417). |

For [image scans](scanning.md#container-images), export daemon-only images to a local OCI layout. Unpack OCI archives or convert Docker archives to layouts. Direct Singularity SIF input is unsupported.

When comparing inventories, recheck CI thresholds against your fixtures. [Credential rules](reference/detection.md#credentials) differ and OpenSSL defaults stay literal. The CLI skips symlinks and groups copies of a certificate under one component. Compare certificate identities separately from [occurrence counts](reference/reports.md#evidence-and-relationships).

## From CBOMkit Action

Run the CLI after checkout and any build steps. Replace `CBOMKIT_LANGUAGES=java,python` with two `--language` flags and regex exclusions with [path globs](scanning.md#ignoring-files-and-directories). This example pins the installer to a specific release:

```yaml
steps:
  - uses: actions/checkout@v7
  - name: Install CBOMkit 3.0.0
    shell: bash
    run: |
      curl -fsSL https://github.com/cbomkit/cbomkit/releases/download/3.0.0/install.sh -o "$RUNNER_TEMP/cbomkit-install.sh"
      bash "$RUNNER_TEMP/cbomkit-install.sh"
      echo "$HOME/.local/bin" >> "$GITHUB_PATH"
  - run: cbomkit scan code . --language java --language python -o cbom.json
  - uses: actions/upload-artifact@v7
    with:
      name: CBOM
      path: cbom.json
```

The CLI consolidates modules and languages into one report with [Git metadata](reference/reports.md#git-metadata) when available. Replace `steps.cbom.outputs.pattern` with the exact `-o` path. The upload step publishes the artifact.
