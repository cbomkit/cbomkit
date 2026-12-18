<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Write a CEL policy

Start with [no-md5.yaml](../../policies/no-md5.yaml). The [CEL-Java YAML format](https://github.com/cel-expr/cel-java/tree/v0.16.0/policy) requires a `name` and a `rule`. CBOMkit splits an optional `@version` suffix: `no-md5@1` gives policy `no-md5`, version `1`.

Choose one nonempty list under `rule`:

- `aggregate` collects all matching outputs in order for independent checks.
- `match` returns the first matching output for mutually exclusive classifications. A branch can contain a nested `rule` as in [quantum_safe.yaml](../../policies/quantum_safe.yaml).

Each `condition` is a boolean CEL expression. Omit it for a fallback. Unmatched components contribute no findings.

## Policy inputs

The policy runs on `metadata.component` when present, then on `components` and their nested components in document order. A valid empty inventory produces no findings.

| Input | Value |
| --- | --- |
| `bom` | Entire JSON document, including metadata and relationships |
| `component` | Current component. Use brackets for hyphenated fields: `component['bom-ref']`. |
| `byRef` | Map from `bom-ref` to component |
| `dependsOn` | Current component's direct dependency references, empty if absent |

Check membership before following references. This condition matches the key linked to `RSA-2048` in the [sample report](../../examples/assessment.cdx.json):

```cel
dependsOn.exists(ref, ref in byRef && byRef[ref].name == 'RSA-2048')
```

JSON objects become maps, arrays become lists and integers are signed 64-bit values. Handle missing fields with `has` or optional access, for example `component.?evidence.occurrences.orValue([])`.

Define reusable expressions in `rule.variables` and refer to earlier ones as `variables.<name>`. Put required checks in conditions because unused variables can be optimized away. Limits are 100,000 comprehension iterations per component and a regex program size of 10,000.

## Finding fields

Use YAML `>-` for the `output` expression. It must return a map of nonempty strings:

| Field | Meaning |
| --- | --- |
| `rule` | Required stable identifier |
| `message` | Required explanation, which can include report values |
| `severity` | Optional: `violation` (default), `warning` or `info`. Only violations fail the check. |
| `result` | Optional classification, such as `unknown` |

[Run the policy](evaluation.md) against a saved report to check the findings and exit code.
