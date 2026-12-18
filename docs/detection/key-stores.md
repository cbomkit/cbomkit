<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Key stores

The scanner recognizes JKS, JCEKS and PKCS#12 by content, including extensionless files such as `cacerts`. Check `additionalContext` on a certificate occurrence for the store type, entry type and available alias.

| Example | Meaning |
| --- | --- |
| `JKS trustedCertEntry: root` | A [trust anchor](trust.md) |
| `JKS PrivateKeyEntry: server` | A certificate in the server key's chain. The private key has a separate component. |
| `PKCS12 certBag` | A certificate without a trust designation |

Stores are read without a password or integrity check. Encrypted PKCS#12 contents are skipped even with an empty password. The scanner warns on stderr with the path and line when known and reports readable entries.

For a store that failed to parse, look for a `configuration` named `pkcs12`, `jks` or `jceks` with `status: unreadable` at its path.
