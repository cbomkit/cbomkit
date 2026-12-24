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
package org.pqca.scan.file.detect.pkcs7;

import static org.pqca.CliLogger.LOG;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.tsp.TSTInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.pqca.CliLogger;

/** Reads direct RFC 3161 signature time stamps without verifying the token or its imprint. */
final class Rfc3161Decoder {
    private Rfc3161Decoder() {}

    /** A view of one token for mapping. Its complete ContentInfo identifies copies of the token. */
    record Timestamp(
            @Nonnull ContentInfo token,
            @Nonnull AlgorithmIdentifier imprintAlgorithm,
            @Nonnull SignerInfo signer,
            @Nullable ASN1Set certificates) {}

    /** All signers in one CMS container share these limits, including malformed entries. */
    static final class Limits {
        private static final int MAX_UNSIGNED_ATTRIBUTES = 256;
        private static final int MAX_TIMESTAMP_VALUES = 256;

        private int unsignedAttributes;
        private int timestampValues;

        private boolean nextAttribute() {
            return ++unsignedAttributes <= MAX_UNSIGNED_ATTRIBUTES;
        }

        private boolean nextValue() {
            return ++timestampValues <= MAX_TIMESTAMP_VALUES;
        }

        void warnIfExceeded(@Nonnull String path) {
            // Report each exceeded limit once for the whole container.
            if (unsignedAttributes > MAX_UNSIGNED_ATTRIBUTES) {
                LOG.warn(
                        "{}: reading only the first {} CMS unsigned attributes.",
                        CliLogger.escape(path),
                        MAX_UNSIGNED_ATTRIBUTES);
            }
            if (timestampValues > MAX_TIMESTAMP_VALUES) {
                LOG.warn(
                        "{}: reading only the first {} CMS signature time-stamp values.",
                        CliLogger.escape(path),
                        MAX_TIMESTAMP_VALUES);
            }
        }
    }

    /** RFC 3161 Appendix A places signature time stamps in the signer's unsigned attributes. */
    @Nonnull
    static List<Timestamp> timestamps(@Nonnull SignerInfo signer, @Nonnull Limits limits) {
        var attributes = signer.getUnauthenticatedAttributes();
        if (attributes == null) {
            return List.of();
        }

        // Read attributes individually so an unrelated or damaged attribute cannot hide a token.
        var timestamps = new ArrayList<Timestamp>();
        for (int i = 0; i < attributes.size() && limits.nextAttribute(); i++) {
            @Nullable ASN1Set values = timestampValues(attributes.getObjectAt(i));
            if (values == null) {
                continue;
            }

            // Each value is a separate ContentInfo and can fail independently.
            for (int j = 0; j < values.size() && limits.nextValue(); j++) {
                try {
                    var token = ContentInfo.getInstance(values.getObjectAt(j));
                    @Nullable Timestamp timestamp = decode(token);
                    if (timestamp != null) {
                        timestamps.add(timestamp);
                    }
                } catch (RuntimeException unreadable) {
                    // Keep the other readable time stamps.
                }
            }
        }
        return timestamps;
    }

    @Nullable private static ASN1Set timestampValues(@Nonnull ASN1Encodable entry) {
        try {
            var attribute = Attribute.getInstance(entry);
            return PKCSObjectIdentifiers.id_aa_signatureTimeStampToken.equals(
                            attribute.getAttrType())
                    ? attribute.getAttrValues()
                    : null;
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    @Nullable private static Timestamp decode(@Nonnull ContentInfo token) {
        // RFC 3161 section 2.4.2 requires SignedData with exactly one TSA signer.
        if (!CMSObjectIdentifiers.signedData.equals(token.getContentType())) {
            return null;
        }
        var signed = SignedData.getInstance(token.getContent());
        if (signed == null || signed.getSignerInfos().size() != 1) {
            return null;
        }

        // The encapsulated TSTInfo carries the imprint of the document signature.
        var content = signed.getEncapContentInfo();
        if (!PKCSObjectIdentifiers.id_ct_TSTInfo.equals(content.getContentType())
                || !(content.getContent() instanceof ASN1OctetString encoded)) {
            return null;
        }
        var info = TSTInfo.getInstance(encoded.getOctets());
        if (!info.getVersion().hasValue(1)
                || info.getMessageImprint().getHashedMessageLength() == 0) {
            return null;
        }

        // Stop at the TSA signer. Never follow its unsigned attributes recursively.
        var signer = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var imprint = info.getMessageImprint().getHashAlgorithm();
        return new Timestamp(token, imprint, signer, signed.getCertificates());
    }
}
