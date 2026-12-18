<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# From CBOMkit 2.x

## Scan a repository

Clone the repository and check out the desired revision before [scanning source code](../scanning/source-code.md). For a PURL, resolve the package to its repository and revision first, or use the 2.x resolver.

```sh
git clone --branch 3.x https://github.com/cbomkit/cbomkit.git checkout
cbomkit scan code ./checkout -o code.json
```

## Use existing reports and services

The CLI leaves stored reports untouched. Open a CLI report with **Upload a CBOM** in the 2.x viewer. Use [`--spec-version 1.6`](../reports/cyclonedx.md) if a consumer cannot read 1.7.

Keep the [2.x deployment](https://github.com/cbomkit/cbomkit/tree/2.x#quick-start) for the web viewer, REST and WebSocket APIs, database inventory and OPA integration. For deployment upgrades, follow the [database migration guide](https://github.com/cbomkit/cbomkit/blob/2.x/docs/DATABASE_MIGRATIONS.md).

## Translate Rego policies

Local [policy evaluation](../policies/evaluation.md) uses CEL and requires no OPA service. Translate custom Rego rules using [`component` and `bom`](../policies/writing-policies.md#policy-inputs) for `some component in input.components` and the full input respectively. Compare the [2.x Rego policy](https://github.com/cbomkit/cbomkit/blob/ff9cf99eb/opa/quantum_safe.rego) with the [3.x quantum readiness check](../policies/quantum-safe.md).
