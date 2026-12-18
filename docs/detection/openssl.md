<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# OpenSSL configuration

The scanner reads `openssl.cnf`, `openssl.cnf.dist` and files ending in `.openssl.cnf`. It groups TLS and digest settings by section and links recognized values to protocols, cipher suites, groups and digests.

- `Groups = X25519MLKEM768` links the hybrid group to both algorithms.
- `CipherString = DEFAULT` remains literal. The scanner does not expand it using the host's OpenSSL installation.

Lines already reported as [credentials](credentials.md) are excluded from configuration settings.
