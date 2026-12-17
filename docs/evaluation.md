<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Evaluating a saved CBOM

Run `cbomkit eval report.json --policy policy.yaml` for each policy revision. Keep the report, policy and JSON result together to reproduce a decision. A `bom-ref` identifies a component within that report and can change on a rescan.

## Writing a rule

The CLI embeds [CEL-Java](https://github.com/cel-expr/cel-java) in the Java 21 runtime. Java validates the report, indexes component references and attaches evidence. Policy authors write boolean conditions and messages. This keeps policy decisions out of discovery and lets several rules report the same component independently.

Save this example as `policy.yaml` and run it against [the sample inventory](../examples/assessment.cdx.json). It reports the public key at `keys/public.der` by following its dependency on `RSA-2048`. The warning leaves the exit code at 0.

```yaml
name: review-keys
version: "1"
variables:
  key: component.?cryptoProperties.relatedCryptoMaterialProperties.orValue({})
rules:
  - id: review-rsa
    severity: warning
    when: >-
      key.?type.orValue('') == 'public-key'
      && has(key.size) && key.size < 3072
      && dependsOn.exists(ref, ref in byRef && byRef[ref].name == 'RSA-2048')
    message: Review this RSA public key before deployment.
```

The policy requires a `name`, `version` and nonempty `rules` list. Give each rule a unique `id`, a CEL `when` condition and a literal `message`. A true condition emits one finding. Optional fields:

- `severity`: `violation` (default), `warning` or `info`. Only violations fail the check.
- `result`: a label such as `unknown` for consumers that distinguish multiple outcomes at the same severity.

Optional `variables` are CEL expressions evaluated once per component in declaration order. Each can refer to earlier variables and the following inputs:

| Input | Value |
| --- | --- |
| `bom` | The complete JSON document, including metadata, relationships and evidence. |
| `component` | The current component. Access hyphenated fields with brackets, e.g. `component['bom-ref']`. |
| `byRef` | Map from `bom-ref` to component. Check `ref in byRef` before following a link that might be unresolved. |
| `dependsOn` | List of the current component’s direct `dependencies[].dependsOn` references, empty if absent. |

The CLI visits `metadata.component` when present, then the inventory in `components`, including nested `components` in document order. Rules run in policy order for each component. Other sections are available through `bom`. A valid empty inventory yields no findings.

CEL sees JSON objects as maps, arrays as lists and integers as signed 64-bit values. Use standard CEL macros such as `has` and `exists`, or the optional extension (`.?` and `orValue`) for fields that can be absent. For example, `component.?evidence.occurrences.orValue([]).exists(o, has(o.line) && o.line > 0)` checks for a source line. Each expression is limited to 100,000 comprehension iterations and a regex program size of 10,000.

## Reading the result

`eval` writes one JSON result to stdout. It includes the policy name and version, `passed`, and `findings` (empty if no rule matched). A finding contains the rule ID, severity, optional result, message, component name, `bom-ref` and the component’s `evidence.occurrences` as `occurrences`. A binary location may omit `line`. No evidence gives `[]`.

Exit `0` means `passed: true`; exit `3` means `passed: false`. Invalid arguments exit `2`. Invalid policy files, malformed or schema-invalid CycloneDX 1.6/1.7 JSON, duplicate component references, matches without a `bom-ref`, and CEL errors exit `1`. The CLI compiles all expressions before visiting components. A failed evaluation writes a diagnostic to stderr without publishing partial findings.

## Moving from the 2.x `quantum_safe` policy

The [3.x policy](../policies/quantum_safe.yaml) is a versioned CEL adaptation of the [2.x Rego policy](https://github.com/cbomkit/cbomkit/blob/ff9cf99eb/opa/quantum_safe.rego). Local evaluation needs no OPA process or network connection. Custom Rego policies need translating to CEL. Use `component` in place of `some component in input.components`, and `bom` for the whole input.

The example targets [Sonar Cryptography 2.0.0](https://github.com/cbomkit/sonar-cryptography/tree/2.0.0). It uses the 1.7 `algorithmFamily` registry, parameter sets and canonical names such as `ML-KEM-768`, `x25519` and `RSA-2048`. The names also work with 1.6, where families are absent. It follows public and private keys’ `algorithmRef` rather than classifying them by the cipher protecting the key.

| Result | Interpretation in this policy |
| --- | --- |
| `quantum-vulnerable` | A recognized classical public-key algorithm or a key linked to one. Violation. |
| `unknown` | Insufficient information, including an unrecognized algorithm or unresolved key. Violation. |
| `quantum-safe` | A recognized post-quantum family or a positive reported NIST level after explicit classifications. Informational. |
| `hybrid` | X-Wing or an explicit hybrid TLS group in `cipherSuites[].tlsGroups`. Informational. |
| `na` | Outside the asymmetric check, for example a hash. Informational. Use [no-md5](../policies/no-md5.yaml) to check MD5 separately. |

The classifications describe individual assets. A hybrid group does not make a classical algorithm safe in other uses. The policy does not infer a hybrid from two unrelated algorithm components. Edit the policy and bump its version to change which results block CI.
