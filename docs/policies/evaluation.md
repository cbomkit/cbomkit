<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Evaluate a saved CBOM

Use a [source build](../../CONTRIBUTING.md#build-from-source) to check a CycloneDX 1.6 or 1.7 JSON report against a local policy:

```sh
cbomkit eval report.json --policy policy.yaml > findings.json
```

Evaluation leaves the input unchanged and needs no access to the original target. Try the [MD5 example](../../README.md#evaluate-a-saved-cbom) for a known violation.

## Use the result in CI

`eval` writes one JSON document to stdout with `policy`, optional `version`, `passed` and `findings`. Each finding includes the [policy output](writing-policies.md#finding-fields), component `name`, `bom-ref` and `occurrences` (empty when evidence is absent).

- **`0`**: `passed: true`. Warnings and informational findings can still be present.
- **`3`**: `passed: false`. At least one violation. The JSON result is complete.
- **`1` or `2`**: check stderr for evaluation or argument errors. Invalid policies or reports, duplicate component references, matches without a `bom-ref` and CEL errors stop evaluation without publishing partial results.

Keep the input report, policy revision and result together. [Component references](../reports/evidence.md) can change between scans.
