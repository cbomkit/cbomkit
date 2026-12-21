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
package org.pqca.scan.file.detect.material;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.Sha256Fingerprint;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.List;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenSslTrust;

/** Component properties for the OpenSSL trust settings of a {@code TRUSTED CERTIFICATE} block. */
final class OpenSslTrustSettings {
    @Nonnull private static final String CERTIFICATE_SHA256 = "cbomkit:certificateSha256";
    @Nonnull private static final String TRUSTED = "cbomkit:opensslTrustedPurposes";
    @Nonnull private static final String REJECTED = "cbomkit:opensslRejectedPurposes";
    @Nonnull private static final String STATUS = "cbomkit:opensslTrustSettings";

    private OpenSslTrustSettings() {}

    /**
     * Repeat a property for each purpose, in OID order. An explicitly empty list has the value
     * {@code none}. The certificate's own SHA-256 groups the components of one certificate.
     */
    static void describe(
            @Nonnull Certificate node,
            @Nonnull X509CertificateHolder holder,
            @Nullable OpenSslTrust trust)
            throws IOException {
        if (trust == null) {
            return;
        }

        // Preserve the underlying certificate fingerprint even if the trust data is unreadable.
        node.addProperty(CERTIFICATE_SHA256, Sha256Fingerprint.of(holder.getEncoded()).hex());
        if (!trust.readable()) {
            node.addProperty(STATUS, "unreadable");
            return;
        }

        // Keep trusted and rejected purposes separate.
        addPurposes(node, TRUSTED, trust.trusted());
        addPurposes(node, REJECTED, trust.rejected());
    }

    private static void addPurposes(
            @Nonnull Certificate node,
            @Nonnull String name,
            @Nullable List<ASN1ObjectIdentifier> purposes) {
        if (purposes == null) {
            return;
        }

        // An explicitly empty list has a different meaning from an absent list.
        if (purposes.isEmpty()) {
            node.addProperty(name, "none");
        }
        for (ASN1ObjectIdentifier purpose : OpenSslTrust.sorted(purposes)) {
            node.addProperty(name, purpose.getId());
        }
    }
}
