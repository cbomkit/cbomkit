/*
 * CBOMkit CLI
 * Copyright (C) 2026 PQCA
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.pqca.scan.file.detect.certificate;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.PublicKey;
import jakarta.annotation.Nonnull;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;

/** One certificate discovery and whether its keystore entry explicitly declares trust. */
public record ObservedCertificate(
        @Nonnull Certificate node, @Nonnull X509CertificateHolder holder, boolean trustedEntry) {
    /** Copies with different OpenSSL trust settings have distinct component identities. */
    @Nonnull
    public String identity() {
        return node.getIdentity().orElseThrow();
    }

    public boolean verifiesWith(@Nonnull SubjectPublicKeyInfo issuerKey) {
        return CertificateSignature.verifies(holder, issuerKey);
    }

    public void useSigningKey(@Nonnull PublicKey key) {
        node.getSignatureAlgorithm()
                .ifPresent(signature -> CertificateSignature.useSigningKey(signature, key));
    }
}
