<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# CycloneDX versions and lifecycle phases

Scans write CycloneDX 1.7 JSON by default. Use `--spec-version 1.6` for older consumers. Both versions include [dependencies and occurrences](evidence.md).

Version 1.7 adds typed links in `relatedCryptographicAssets` and registry identifiers in `algorithmFamily` and `ellipticCurve` where available. For example, a P-256 key's algorithm keeps `curve: secp256r1` and adds `ellipticCurve: nist/P-256`.

## Lifecycle phase

| Scan | `metadata.lifecycles` |
| --- | --- |
| `code` | `build` |
| `dir` | Omitted unless you [set `--phase`](../scanning/directories.md) |
| `image` | `post-build` |

Only `scan dir` accepts `--phase`. It changes the metadata alone. Run `cbomkit scan dir --help` for accepted values.

Every report lists CBOMkit as the first tool. Source scans also list the Sonar Cryptography Plugin and include [Git metadata](../scanning/source-code.md#git-metadata) when available.
