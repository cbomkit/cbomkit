<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Scanning

| To find… | Use |
| --- | --- |
| Cryptography used by an application | [`scan code`](source-code.md) on a local checkout |
| Keys, certificates, credentials and settings stored in files | [`scan dir`](directories.md) on a directory, including a checkout |
| Files present after applying all image layers | [`scan image`](container-images.md) on a registry reference or OCI layout |

Each command writes one [report](../reports/README.md). To cover both source code and files in a checkout, run `code` and `dir` with separate output paths.

See [exclusions](exclusions.md) to skip files or directories.
