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

import com.ibm.mapper.model.Sha256Fingerprint;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.List;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenSslTrust;

/**
 * The identity that decides which copies of a certificate share a component. The report names a
 * certificate {@code certificate@id:<identity>} and merges components with the same identity.
 */
final class CertificateIdentity {
    private CertificateIdentity() {}

    /**
     * The SHA-256 of the whole DER certificate. Copies with different OpenSSL trust settings must
     * stay apart, so a block with settings instead hashes {@code SEQUENCE { certificate, [0]
     * trusted OPTIONAL, [1] rejected OPTIONAL, [2] NULL OPTIONAL }}. Each list is sorted and [2]
     * marks unreadable settings. The alias and key identifier do not contribute.
     */
    @Nonnull
    static String of(@Nonnull X509CertificateHolder holder, @Nullable OpenSslTrust trust)
            throws IOException {
        // Plain certificates use the fingerprint of the original encoding.
        if (trust == null) {
            return Sha256Fingerprint.of(holder.getEncoded()).hex();
        }

        // Tag each trust list separately so an absent list differs from an empty one.
        ASN1EncodableVector fields = new ASN1EncodableVector();
        fields.add(holder.toASN1Structure());
        if (trust.trusted() != null) {
            fields.add(purposes(0, trust.trusted()));
        }
        if (trust.rejected() != null) {
            fields.add(purposes(1, trust.rejected()));
        }

        // Distinguish unreadable settings from a certificate with no local restrictions.
        if (!trust.readable()) {
            fields.add(new DERTaggedObject(false, 2, DERNull.INSTANCE));
        }

        return Sha256Fingerprint.of(new DERSequence(fields).getEncoded(ASN1Encoding.DER)).hex();
    }

    @Nonnull
    private static DERTaggedObject purposes(int tag, @Nonnull List<ASN1ObjectIdentifier> purposes) {
        return new DERTaggedObject(false, tag, new DERSequence(OpenSslTrust.sorted(purposes)));
    }
}
