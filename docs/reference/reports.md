<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Reading a CBOM

## Evidence and relationships

In the [sample report](../../examples/assessment.cdx.json), follow the public key to its algorithm:

1. Find `bom-ref: key` in `components`. Its `evidence.occurrences` points to `keys/public.der`.
2. Find `ref: key` in `dependencies`. Its `dependsOn` list contains `rsa`.
3. Look up `bom-ref: rsa` to find `RSA-2048`. The key's `algorithmRef` also points there.

A `bom-ref` identifies a component within one report and can change on a rescan. A component can have several occurrences, such as copies of a certificate or the same algorithm used in two languages.

Paths are relative to the scan root. Text line numbers start at one when known. Binary findings can omit the line. `additionalContext` can identify a [key store entry](detection.md#key-stores), the role of a key or a certificate's [OpenSSL trust settings](detection.md#openssl-trust-settings) in that file.

## CycloneDX version

Scans write CycloneDX 1.7 JSON by default. Use `--spec-version 1.6` for older consumers. Both versions include dependencies and occurrences.

Version 1.7 adds typed links in `relatedCryptographicAssets` and registry identifiers in `algorithmFamily` and `ellipticCurve` where available. For example, a P-256 key's algorithm keeps `curve: secp256r1` and adds `ellipticCurve: nist/P-256`.

## Lifecycle phase

| Scan | `metadata.lifecycles` |
| --- | --- |
| `code` | `build` |
| `dir` | Omitted unless you set `--phase`, for example `--phase operations` |
| `image` | `post-build` |

Only `scan dir` accepts `--phase`. It changes the metadata alone. Run `cbomkit scan dir --help` for accepted values.

Every report lists CBOMkit as the first tool. Source scans also list the Sonar Cryptography Plugin.

## Git metadata

Only `scan code` looks for a Git worktree in the checkout and its parents. It reads local data without fetching and omits unknown values from `metadata.properties`.

| Property | Source |
| --- | --- |
| `gitUrl` | `origin` without user info, query or fragment. For GitHub, GitLab and Bitbucket public hosts without an explicit port, HTTP(S), SSH and Git URLs become HTTPS repository links. |
| `revision` | Current branch. For a detached `HEAD`, a matching GitHub Actions ref takes priority over a single tag pointing at the commit. |
| `commit` | Full commit ID at `HEAD` |

In GitHub Actions, `GITHUB_SERVER_URL` and `GITHUB_REPOSITORY` supply the URL and `GITHUB_REF_NAME` supplies the detached revision. `GITHUB_SHA` must match `HEAD` and any `origin` must identify the same repository. Otherwise only local data applies. For an archive without Git data, workflow metadata applies only when scanning `GITHUB_WORKSPACE` itself.
