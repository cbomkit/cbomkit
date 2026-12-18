<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# From CBOMkit Action

Run the CLI after checkout and any build steps. Replace `CBOMKIT_LANGUAGES=java,python` with two `--language` flags and regex exclusions with [path globs](../scanning/exclusions.md).

This example pins the installer to a specific release:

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

The CLI consolidates modules and languages into one report with [Git metadata](../scanning/source-code.md#git-metadata) when available. Replace `steps.cbom.outputs.pattern` with the exact `-o` path. The upload step publishes the artifact.
