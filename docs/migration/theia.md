<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# From CBOMkit Theia

| Theia | CBOMkit 3.x |
| --- | --- |
| `cbomkit-theia dir ./rootfs > dir.json` | `cbomkit scan dir ./rootfs -o dir.json` |
| `cbomkit-theia image docker.io/library/nginx:alpine > image.json` | `cbomkit scan image docker.io/library/nginx:alpine -o image.json` |
| `--ignore 'testdata/,**/node_modules/'` | `--ignore 'testdata/' --ignore '**/node_modules/'` |
| `--plugins` or YAML configuration | All [detectors](../detection/README.md) run. Use CLI options and [path exclusions](../scanning/exclusions.md). |
| `--bom` and `java.security` | Keep Theia for enriching an existing BOM or [checking JDK restrictions](https://github.com/cbomkit/cbomkit/issues/417). |

For [image scans](../scanning/container-images.md), export daemon-only images to a local OCI layout. Unpack OCI archives or convert Docker archives to layouts. Direct Singularity SIF input is unsupported.

## Compare inventories

- [Credential rules](../detection/credentials.md) differ. Recheck CI thresholds against your fixtures even if you lower `--confidence`.
- [OpenSSL](../detection/openssl.md) defaults stay literal, so suite counts can differ.
- [Evidence](../reports/evidence.md) uses relative paths and one-based text lines. The CLI skips symlinks and groups copies of a certificate under one component. Compare certificate identities separately from occurrence counts.
