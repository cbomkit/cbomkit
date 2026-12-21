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
package org.pqca.detect.keys;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.Sha256Fingerprint;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.detect.keys.DecodedMaterial.OpenSslTrust;

import java.io.IOException;
import java.util.Comparator;
import java.util.List;

/**
 * Identities and properties for OpenSSL trust settings. Copies of a certificate share a component
 * only when their settings match.
 */
final class OpenSslTrustSettings {
    @Nonnull private static final String CERTIFICATE_SHA256 = "cbomkit:certificateSha256";
    @Nonnull private static final String TRUSTED = "cbomkit:opensslTrustedPurposes";
    @Nonnull private static final String REJECTED = "cbomkit:opensslRejectedPurposes";
    @Nonnull private static final String STATUS = "cbomkit:opensslTrustSettings";

    // OpenSSL tests membership, so neither the order nor repetition of a purpose matters.
    @Nonnull
    private static final Comparator<ASN1ObjectIdentifier> OID_ORDER =
            (a, b) -> {
                String[] x = a.getId().split("\\.");
                String[] y = b.getId().split("\\.");
                for (int i = 0; i < Math.min(x.length, y.length); i++) {
                    int order = Integer.compare(x[i].length(), y[i].length());
                    if (order == 0) {
                        order = x[i].compareTo(y[i]);
                    }
                    if (order != 0) {
                        return order;
                    }
                }
                return Integer.compare(x.length, y.length);
            };

    private OpenSslTrustSettings() {}

    /**
     * The SHA-256 of the whole DER certificate, as for a plain copy. With settings, the SHA-256 of
     * {@code SEQUENCE { certificate, [0] trusted OPTIONAL, [1] rejected OPTIONAL, [2] NULL
     * OPTIONAL }}, where each list is sorted and [2] marks unreadable settings. The alias and key
     * identifier do not contribute.
     */
    @Nonnull
    static String identity(@Nonnull X509CertificateHolder holder, @Nullable OpenSslTrust trust)
            throws IOException {
        if (trust == null) {
            return Sha256Fingerprint.of(holder.getEncoded()).hex();
        }
        ASN1EncodableVector fields = new ASN1EncodableVector();
        fields.add(holder.toASN1Structure());
        if (trust.trusted() != null) {
            fields.add(new DERTaggedObject(false, 0, new DERSequence(sorted(trust.trusted()))));
        }
        if (trust.rejected() != null) {
            fields.add(new DERTaggedObject(false, 1, new DERSequence(sorted(trust.rejected()))));
        }
        if (!trust.readable()) {
            fields.add(new DERTaggedObject(false, 2, DERNull.INSTANCE));
        }
        return Sha256Fingerprint.of(new DERSequence(fields).getEncoded(ASN1Encoding.DER)).hex();
    }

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
        node.addProperty(CERTIFICATE_SHA256, Sha256Fingerprint.of(holder.getEncoded()).hex());
        if (!trust.readable()) {
            node.addProperty(STATUS, "unreadable");
            return;
        }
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
        if (purposes.isEmpty()) {
            node.addProperty(name, "none");
        }
        for (ASN1ObjectIdentifier purpose : sorted(purposes)) {
            node.addProperty(name, purpose.getId());
        }
    }

    @Nonnull
    private static ASN1ObjectIdentifier[] sorted(@Nonnull List<ASN1ObjectIdentifier> purposes) {
        return purposes.stream().distinct().sorted(OID_ORDER).toArray(ASN1ObjectIdentifier[]::new);
    }
}
