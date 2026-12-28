<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Evaluating a saved CBOM

Use a [source build](../CONTRIBUTING.md#build-from-source) to check a CycloneDX 1.6 or 1.7 JSON report against a local [CEL](https://cel.dev/) policy. Evaluation leaves the report unchanged and needs no access to the original target.

```sh
cbomkit eval report.json --policy policy.yaml > findings.json
```

## Reading the result

`eval` writes one JSON document to stdout with `policy`, optional `version`, `passed` and `findings`. Each finding includes the [policy output](#finding-fields), component `name`, `bom-ref` and `occurrences` (empty when evidence is absent).

| Exit | Meaning for CI |
| --- | --- |
| `0` | `passed: true`. Warnings and informational findings can still be present. |
| `3` | `passed: false`. At least one violation. The JSON result is complete. |
| `1` or `2` | Evaluation or argument error. Check stderr. No partial results are published. |

Invalid policies or reports, duplicate component references, matches without a `bom-ref` and CEL errors fail evaluation. Keep the report, policy revision and result together because [references can change](reference/reports.md#evidence-and-relationships) between scans.

## Writing a rule

Start with [no-md5.yaml](../policies/no-md5.yaml) and [run it on the sample](../README.md#evaluate-a-saved-cbom). The [CEL-Java YAML format](https://github.com/cel-expr/cel-java/tree/v0.16.0/policy) requires a `name` and a `rule`. An optional `@version` suffix splits `no-md5@1` into policy `no-md5`, version `1`.

Choose one nonempty list under `rule`:

- `aggregate` collects all matching outputs in order for independent checks.
- `match` returns the first matching output for mutually exclusive classifications. A branch can contain a nested `rule` as in [quantum_safe.yaml](../policies/quantum_safe.yaml).

Each `condition` is a boolean CEL expression. Omit it for a fallback. Unmatched components contribute no findings.

## Policy inputs

The policy runs on `metadata.component` when present, then on `components` and their nested components in document order. A valid empty inventory produces no findings.

| Input | Value |
| --- | --- |
| `bom` | Entire JSON document, including metadata and relationships |
| `component` | Current component. Use brackets for hyphenated fields: `component['bom-ref']`. |
| `byRef` | Map from `bom-ref` to component |
| `dependsOn` | Current component's direct dependency references, empty if absent |
| `chains` | [Issuer chains](#certificate-issuer-chains) for the current certificate, `[]` for other components |

Check membership before following references. This condition matches the key linked to `RSA-2048` in the [sample report](../examples/assessment.cdx.json):

```cel
dependsOn.exists(ref, ref in byRef && byRef[ref].name == 'RSA-2048')
```

JSON objects become maps, arrays become lists and integers are signed 64-bit values. Handle missing fields with `has` or optional access, for example `component.?evidence.occurrences.orValue([])`.

Define reusable expressions in `rule.variables` and refer to earlier ones as `variables.<name>`. Put required checks in conditions because unused variables can be optimized away. Limits are 100,000 comprehension iterations per component and a regex program size of 10,000.

## Certificate issuer chains

`chains` follows the [issuer links](reference/detection.md#certificate-issuers-and-trust) in the saved report. CycloneDX 1.7 labels these links `issuer`. In 1.6, `eval` uses dependencies from one certificate to another. Evaluation does not verify signatures, validate paths or look up missing certificates.

Each chain has `issuers`, ordered from the direct issuer outward, and `end`. The current certificate stays in `component`. If it has no issuer, its chain has an empty `issuers` list. The walk continues past a trust anchor.

| `end` | Meaning |
| --- | --- |
| `root` | The scanner recorded a verified self-signature (`cbomkit:selfSigned`). Matching names alone are insufficient, including in older reports. |
| `public` | The last certificate belongs to a CCADB program and has no further issuer, or the scanner supplied a CCADB issuer from its offline snapshot. |
| `missing` | The report gives no further issuer or a referenced issuer is missing. |
| `cycle` | The next certificate already appears on this path. The repeated certificate is omitted. |
| `truncated` | An issuer or another path was omitted because of a traversal limit. |

`eval` follows up to **16 issuers per path** and returns up to **256 paths per certificate**, in depth-first order. A longer path keeps its first 16 issuers with `end: truncated`. If more paths exist, `eval` appends one extra `{issuers: [], end: 'truncated'}` marker. Use `chains.exists(c, c.end in ['missing', 'cycle', 'truncated'])` to flag incomplete information.

### Issuer fields

| Field | Meaning |
| --- | --- |
| `name`, `source` | Subject name (component name if absent) and `scan` or `ccadb` |
| `sha256`, `bom-ref` | Whole-certificate SHA-256 when unambiguous, and the component reference when present. The 1.7 `fingerprint` covers only the signed portion. |
| `ca`, `caKnown` | For scanned certificates, `ca` reflects `basicConstraints` and `caKnown` says whether the flag is available. CycloneDX 1.6 has no extensions, so `caKnown` is false. |
| `trustAnchor` | Whether the scanner recorded `cbomkit:trustAnchor` |
| `algorithm`, `curve`, `ellipticCurve`, `size` | Subject key algorithm name, curve identifiers and key size in bits, when reported |
| `rootPrograms`, `intermediatePrograms` | CCADB program names for each role, or empty lists |
| `notValidBefore`, `notValidAfter` | Validity dates when reported |

When `cbomkit:publicIssuer*` properties identify an issuer outside the scan, `eval` adds one final `source: ccadb` entry. Its name comes from the child's issuer name and `ca` is true. The entry has no `bom-ref`, dates, curve fields or size. It combines program names across matches in `programs`. Older reports lack separate program roles, so both role lists stay empty. If several fingerprints or algorithms match, the corresponding scalar field stays absent.

### Policy examples

For a P-256 root, a P-384 intermediate and a P-384 leaf in a 1.7 report, this policy flags both the intermediate and the leaf. A P-256 leaf under P-384 CAs passes. Check `chains.exists(c, c.issuers.exists(i, !i.caKnown))` separately if an unknown CA flag needs review.

```yaml
name: chain-p256@0
rule:
  aggregate:
    - condition: >-
        chains.exists(c, c.issuers.exists(i, i.ca && i.?algorithm.orValue('') == 'EC-secp256r1'))
      output: "{'rule': 'chain-p256', 'message': 'A CA in a chain uses P-256.'}"
```

A cross-signed intermediate can give a leaf two paths, one to a P-256 root and another to a P-384 root. To check only paths to roots in the Chrome program, keep both conditions inside the same `exists`. This avoids combining a program from one path with a key from the other.

```cel
chains.exists(c,
  c.end in ['root', 'public'] && size(c.issuers) > 0
  && 'Chrome' in c.issuers[size(c.issuers) - 1].rootPrograms
  && c.issuers.exists(i, i.ca && i.?algorithm.orValue('') == 'EC-secp256r1'))
```

## Finding fields

Use YAML `>-` for the `output` expression. It must return a map of nonempty strings:

| Field | Meaning |
| --- | --- |
| `rule` | Required stable identifier |
| `message` | Required explanation, which can include report values |
| `severity` | Optional: `violation` (default), `warning` or `info`. Only violations fail the check. |
| `result` | Optional classification, such as `unknown` |

## Quantum readiness

```sh
cbomkit eval examples/assessment.cdx.json --policy policies/quantum_safe.yaml > findings.json
```

The sample covers all five classifications. The policy treats `quantum-vulnerable` and `unknown` as violations, so the example exits with `3`.

| Result | Example | Meaning |
| --- | --- | --- |
| `quantum-vulnerable` | `RSA-2048` and its linked key | Classical public-key algorithm |
| `unknown` | `Unknown` | Unrecognized algorithm or unresolved key |
| `quantum-safe` | `ML-KEM-768` | Recognized post-quantum family or positive NIST quantum security level after explicit checks |
| `hybrid` | `X25519MLKEM768` | Explicit hybrid TLS group or X-Wing |
| `na` | `MD5` | Outside the asymmetric check. Use [no-md5.yaml](../policies/no-md5.yaml) for MD5. |

The policy uses CycloneDX 1.7 families, parameter sets and canonical names. Names also work with 1.6. For keys it follows `algorithmRef`; `securedBy` describes protection. Two unrelated algorithms do not establish a hybrid. A hybrid group leaves separate classical uses subject to review.

For existing Rego policies, see [migration from 2.x](migration.md#from-cbomkit-2x).
