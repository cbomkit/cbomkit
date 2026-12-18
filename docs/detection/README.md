<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Detection in files

[Directory](../scanning/directories.md) and [image](../scanning/container-images.md) scans run all file detectors.

- [Certificates](certificates.md): X.509, PKCS#7 bundles and signing requests
- [Keys](keys.md): public, private and encrypted keys
- [Key stores](key-stores.md): JKS, JCEKS and PKCS#12 entries
- [Trust](trust.md): verified issuers, trust anchors and public CAs
- [Credentials](credentials.md): API tokens, passwords and confidence levels
- [OpenSSL](openssl.md): TLS and digest settings

## Embedded material

The scanner reads indented PEM in YAML and single-line strings with escaped line breaks or JSON escapes. Evidence points to the original `BEGIN` marker.

In Kubernetes manifests, it decodes one layer of base64 in `Secret.data`, `ConfigMap.binaryData` and the kubeconfig fields `certificate-authority-data`, `client-certificate-data` and `client-key-data`. Keys, certificates and key stores point to the line and column where the encoded value starts.
