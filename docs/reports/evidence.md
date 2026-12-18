<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Evidence and relationships

In the [sample report](../../examples/assessment.cdx.json), follow the public key to its algorithm:

1. Find the component with `bom-ref: key`. Its `evidence.occurrences` points to `keys/public.der`.
2. Find `ref: key` in `dependencies`. Its `dependsOn` list contains `rsa`.
3. Look up `bom-ref: rsa` in `components` to find `RSA-2048`. The key's `algorithmRef` also points there.

A `bom-ref` identifies a component within one report and can change on a rescan. For certificate chains, follow the [verified issuer links](../detection/trust.md).

## Locations

One component can have several occurrences, such as the same algorithm used in two source languages or copies of a certificate. Paths are relative to the scan root. Text locations use one-based line numbers when known. Binary findings can omit the line. `additionalContext` can identify a [key store entry](../detection/key-stores.md) or the role of a key.
