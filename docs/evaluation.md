<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Evaluating a saved CBOM

Run `cbomkit eval report.json --policy policy.yaml` for each policy revision. Keep the report, policy, evaluation date, exceptions and result together to reproduce a decision. A `bom-ref` identifies a component within that report and can change on a rescan.

Start with [P-256 CA migration](../policies/p256-ca-migration.yaml), [certificate and key checks](../policies/certificate-and-key-checks.yaml) or your own CEL expressions. Every policy supports [exceptions](../README.md#approved-exceptions).

## Writing a rule

The CLI uses [CEL-Java 0.16.0's YAML policy parser and compiler](https://github.com/cel-expr/cel-java/tree/v0.16.0/policy/src/main/java/dev/cel/policy). CEL-Java compiles the entire policy into one program. CBOMkit runs that program for each component and adds the component’s identity and evidence to the returned findings.

Save this example as `policy.yaml` and run it against [the sample inventory](../examples/assessment.cdx.json). It reports the public key at `keys/public.der` by following its dependency on `RSA-2048`. The warning leaves the exit code at 0.

```yaml
name: review-keys@1
rule:
  variables:
    - name: material
      expression: component.?cryptoProperties.relatedCryptoMaterialProperties.orValue({})
  aggregate:
    - condition: >-
        variables.material.?type.orValue('') == 'public-key'
        && has(variables.material.size) && variables.material.size < 3072
        && dependsOn.exists(ref, ref in byRef && byRef[ref].name == 'RSA-2048')
      output: >-
        {'rule': 'review-rsa', 'severity': 'warning',
         'message': 'Review the RSA key ' + component.name + ' before deployment.'}
```

```sh
cbomkit eval examples/assessment.cdx.json --policy policy.yaml
```

Give the policy a `name`. CEL-Java has no separate version field. CBOMkit reads an optional `@version` suffix from the name, so `review-keys@1` appears in the report as `"policy": "review-keys", "version": "1"`.

Choose one nonempty list under `rule`:

- `aggregate` collects all matching outputs in order. Use it for independent checks, as in [no-md5](../policies/no-md5.yaml).
- `match` returns the first matching output. Use it for mutually exclusive classifications. A branch can contain a nested `rule` in place of `output`, as in [quantum_safe](../policies/quantum_safe.yaml).

`condition` is a boolean CEL expression. Omitting it makes the branch unconditional, useful as a final fallback. If nothing matches, the component contributes no findings.

`output` is a CEL expression that returns a map. Use the YAML `>-` block scalar as above to keep the expression as text. CBOMkit expects these string fields:

- `rule` and `message` (required): a stable rule identifier and an explanation. The message can use values from the report.
- `severity`: `violation` (default), `warning` or `info`. Only violations fail the check.
- `result`: a label such as `unknown` for consumers that distinguish multiple outcomes at the same severity.

## Policy inputs

Define reusable expressions in `rule.variables` and reference them as `variables.<name>`. Expressions can refer to earlier variables and the inputs below. CEL-Java can optimize away unused expressions, so put required checks in conditions.

| Input | Value |
| --- | --- |
| `bom` | The complete JSON document, including metadata, relationships and evidence. |
| `component` | The current component. Access hyphenated fields with brackets, e.g. `component['bom-ref']`. |
| `byRef` | Map from `bom-ref` to component. Check `ref in byRef` before following a link that might be unresolved. |
| `dependsOn` | List of the current component’s direct `dependencies[].dependsOn` references, empty if absent. |
| `asOf` | Evaluation date as a `YYYY-MM-DD` string, set by `--as-of` or today in UTC. |
| `key` | For a key component, its reported key details, `certificates` (certificates using this subject key) and `issuesCertificates` (an issuer link uses this key). Empty map for other assets. |
| `certificate` | For a certificate, `name`, `ca`, `caKnown` (false for 1.6), `public`, `keyUsage` and `extendedKeyUsage` lists, optional `notValidBefore` and `notValidAfter` timestamp strings, and its subject key’s details. Empty map for other assets. |
| `chain` | Issuers in order of increasing distance from this certificate, including the root. Scanned issuers have the same fields as `certificate`. A public issuer supplied by the snapshot has the name, CA flags, public status and available key details. Empty for other assets. |
| `chainResolved` | Whether the certificate reaches a self-issued certificate, trust anchor or known public CA. False for other assets. |

Key details come from the saved CBOM. `algorithm` is the linked algorithm component’s name, and `size` is the key material’s reported bit length. The fields of `algorithmProperties` are available directly, including `algorithmFamily`, `curve`, `ellipticCurve` and `parameterSetIdentifier` when present. For example, a report can supply `algorithm: EC-secp256r1`, `curve: secp256r1` and `ellipticCurve: nist/P-256`. The evaluator preserves these values and leaves missing fields absent.

Use `chain.exists(i, i.ca && i.?algorithm.orValue('') == 'EC-secp256r1')` to check for a P-256 issuer by name. Check `chainResolved` when a missing issuer could change the decision. Use `timestamp(certificate.notValidAfter)` to compare instants including their UTC offsets.

Issuer links come from certificate dependencies or `issuer` relationships in `relatedCryptographicAssets`. The evaluator visits each cross-signed issuer once and excludes the starting certificate, even in a cycle. It uses the report’s `cbomkit:rootPrograms` and `cbomkit:intermediatePrograms` for public status. A verified missing issuer can appear through `cbomkit:publicIssuerPrograms` and `cbomkit:publicIssuerKeyAlgorithm` on its child. Evaluation never fetches a certificate or consults the current trust store.

The CLI visits `metadata.component` when present, then the inventory in `components`, including nested `components` in document order. Other sections are available through `bom`. A valid empty inventory yields no findings.

CEL sees JSON objects as maps, arrays as lists and integers as signed 64-bit values. Use standard CEL macros such as `has` and `exists`, or the optional extension (`.?` and `orValue`) for fields that can be absent. For example, `component.?evidence.occurrences.orValue([]).exists(o, has(o.line) && o.line > 0)` checks for a source line. The program has a limit of 100,000 comprehension iterations per component and a regex program size limit of 10,000.

## Reading the result

`eval` writes one JSON result to stdout. It includes the policy name, optional version, `passed`, and `findings` (empty if no rule matched). The result includes `asOf` when the compiled policy uses it or you supply `--as-of` or `--exceptions`. A finding contains the rule ID, severity, optional result, message, component name, `bom-ref` and the component’s remaining `evidence.occurrences` as `occurrences`. A binary location may omit `line`. No evidence gives `[]`. The optional `exceptions` list records approvals and their matches.

Exit `0` means `passed: true`; exit `3` means `passed: false`. Invalid arguments exit `2`. Invalid policy files, malformed or schema-invalid CycloneDX 1.6/1.7 JSON, duplicate component references, matches without a `bom-ref`, and CEL errors exit `1`. The CLI compiles the policy before visiting components and checks the fields of each returned finding at runtime. A failed evaluation writes a diagnostic to stderr without publishing partial findings.

## Moving from the 2.x `quantum_safe` policy

The [3.x policy](../policies/quantum_safe.yaml) is a versioned CEL adaptation of the [2.x Rego policy](https://github.com/cbomkit/cbomkit/blob/ff9cf99eb/opa/quantum_safe.rego). Local evaluation needs no OPA process or network connection. Custom Rego policies need translating to CEL. Use `component` in place of `some component in input.components`, and `bom` for the whole input.

The policy uses the CycloneDX 1.7 `algorithmFamily` registry, parameter sets and canonical names from [Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography), such as `ML-KEM-768`, `x25519` and `RSA-2048`. The names also work with 1.6, where families are absent. The policy follows public and private keys’ `algorithmRef` rather than classifying them by the cipher protecting the key.

| Result | Interpretation in this policy |
| --- | --- |
| `quantum-vulnerable` | A recognized classical public-key algorithm or a key linked to one. Violation. |
| `unknown` | Insufficient information, including an unrecognized algorithm or unresolved key. Violation. |
| `quantum-safe` | A recognized post-quantum family or a positive reported NIST level after explicit classifications. Informational. |
| `hybrid` | X-Wing or an explicit hybrid TLS group in `cipherSuites[].tlsGroups`. Informational. |
| `na` | Outside the asymmetric check, for example a hash. Informational. Use [no-md5](../policies/no-md5.yaml) to check MD5 separately. |

The classifications describe individual assets. A hybrid group does not make a classical algorithm safe in other uses. The policy does not infer a hybrid from two unrelated algorithm components. Edit the policy and bump its version to change which results block CI.
