<!-- Copyright (C) 2026 PQCA -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Certificates and signing requests

Each X.509 certificate links to its subject key, signature algorithm and [verified issuers](trust.md). Copies share one component with an [occurrence](../reports/evidence.md) for each location.

| Input | Report |
| --- | --- |
| PKCS#7 bundle (DER, BER or PEM labeled `PKCS7`, `CMS` or `CERTIFICATE`) | One entry per distinct certificate |
| PKCS#10 request (DER or PEM labeled `CERTIFICATE REQUEST` or `NEW CERTIFICATE REQUEST`) | Requester's public key with `PKCS#10 request` in `additionalContext`. Only issued certificates produce X.509 components. |

Both formats are recognized by content. See also [Kubernetes manifests](README.md#embedded-material) and [OpenSSH certificates](keys.md).

## Identifiers and signatures

The component name uses the SHA-256 hash of the full DER certificate. The CycloneDX 1.7 `fingerprint` covers only `TBSCertificate`, excluding the signature. Public key fingerprints cover DER `SubjectPublicKeyInfo`.

Version 1.7 includes the serial number and available basic constraints, key usages, extended key usages, subject alternative names and key identifiers. A missing CA flag stays absent.

RSA and RSA-PSS signature lengths reveal the issuer's modulus length in octets. For example, `RSA-PKCS1-1.5-SHA-256-4096` denotes a 512-byte signature. An ECDSA signature alone cannot identify the curve.
