<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Check quantum readiness

Run the [quantum safety policy](../../policies/quantum_safe.yaml) using a [source build](../../CONTRIBUTING.md#build-from-source):

```sh
cbomkit eval examples/assessment.cdx.json --policy policies/quantum_safe.yaml > findings.json
```

The [sample report](../../examples/assessment.cdx.json) includes all five results. The command exits with `3` because the policy treats both classical public-key cryptography and insufficient information as violations.

| Result | Example | Meaning |
| --- | --- | --- |
| `quantum-vulnerable` | `RSA-2048` and its linked key | Classical public-key algorithm |
| `unknown` | `Unknown` | Unrecognized algorithm or unresolved key |
| `quantum-safe` | `ML-KEM-768` | Recognized post-quantum family or positive NIST quantum security level after explicit checks |
| `hybrid` | `X25519MLKEM768` | Explicit hybrid TLS group or X-Wing |
| `na` | `MD5` | Outside the asymmetric check. Use [no-md5.yaml](../../policies/no-md5.yaml) for MD5. |

The policy uses CycloneDX 1.7 families, parameter sets and canonical names. Names also work with 1.6. For public and private keys it follows `algorithmRef`; `securedBy` describes key protection.

Each classification applies to one asset. A hybrid group leaves separate classical uses subject to review. Two unrelated algorithms do not establish a hybrid. Bump the policy version when changing which findings block CI.
