<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Certificate issuers and trust

**A verified issuer link confirms a signature.** The scanner does not validate a certification path, CA authorization, dates, revocation or client acceptance. An absent property means the fact is unknown.

## Follow an issuer

Follow a certificate's `dependsOn` references to issuer certificates, then each issuer's `subjectPublicKeyRef` to its key. CycloneDX 1.7 also labels issuers in `certificateProperties.relatedCryptographicAssets` with `type: issuer`.

The child's issuer name must match the candidate's subject name. Authority and subject key identifiers must agree when both are present. Several certificates can verify the signature with the same key. A verified self-signature supplies signing parameters without a self-link.

## Interpret trust properties

| Certificate property | Meaning |
| --- | --- |
| `cbomkit:trustAnchor` | At least one occurrence is a trusted [key store entry](key-stores.md) or comes from a trust location. A self-signature alone is insufficient. |
| `cbomkit:rootPrograms` | Programs that list this exact certificate as an included root in the [Common CA Database (CCADB)](https://www.ccadb.org/resources) |
| `cbomkit:intermediatePrograms` | Programs that mark this exact intermediate as trusted and not revoked in CCADB |
| `cbomkit:publicIssuerSha256`, `cbomkit:publicIssuerPrograms`, `cbomkit:publicIssuerKeyAlgorithm` | Fingerprints, programs and signing-key algorithm of matching public issuers when no scanned issuer verifies |

CCADB matches exact certificates by whole-DER SHA-256. An offline issuer lookup requires the child's authority key identifier, matching issuer name and a valid signature. It can supply signing parameters even without program trust and never adds occurrences for certificates found only in CCADB.

## Trust store locations

The scanner recognizes bundles such as `/etc/ssl/certs/ca-certificates.crt` and dedicated directories such as `/etc/pki/ca-trust/source/anchors/`. [Built-in locations](../../src/main/java/org/pqca/detect/keys/TrustStoreLocations.java) exclude `/etc/ssl/certs/server.crt`, blocklists and mixed trust/distrust bundles.

On Debian and Ubuntu, local PEM `.crt` files under `/usr/local/share/ca-certificates/` qualify. Packaged ones under `/usr/share/ca-certificates/` must be enabled in the scanned `/etc/ca-certificates.conf`.

To designate application anchors:

```sh
cbomkit scan dir ./rootfs --trust-store opt/app/roots.pem --trust-store opt/team/anchors/ -o dir.json
```

Paths are literal and relative to the directory or image root, even with a leading `/`. Use `/` separators and omit `..`. Directories include descendants. [Exclusions](../scanning/exclusions.md) still apply. Private-key chains and standalone PKCS#12 bags keep their original roles.

## Refresh the CCADB snapshot

Issuer checks use a local snapshot. Check `cbomkit:ccadbDate` in `metadata.properties` for its UTC download date. To refresh it, run the [update script](../../scripts/update-ccadb.py) from the repository root with [uv](https://docs.astral.sh/uv/):

```sh
uv run --no-project --with asn1crypto python scripts/update-ccadb.py ccadb.json.gz
cbomkit scan dir ./rootfs --ccadb ccadb.json.gz -o directory.json
```

Only the first command downloads data. `scan image` also accepts `--ccadb`. To replace the bundled snapshot, write to `src/main/resources/ccadb.json.gz`. For redistribution, see the [attribution](../../THIRD-PARTY-NOTICES.txt) and [license](../../src/main/resources/META-INF/third-party/CDLA-Permissive-2.0.txt).
