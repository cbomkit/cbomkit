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

import static org.bouncycastle.asn1.microsoft.MicrosoftObjectIdentifiers.microsoft;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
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
import org.pqca.scan.file.material.ObservedCmsSignature.SignerRole;

/** Reads direct RFC 3161 time stamps and, on PE signers, nested Authenticode signatures. */
record CmsUnsignedAttributes(
        @Nonnull List<Timestamp> timestamps, @Nonnull List<ContentInfo> nestedSignatures) {
    private static final ASN1ObjectIdentifier SPC_RFC3161 = microsoft.branch("3.3.1");
    private static final ASN1ObjectIdentifier SPC_NESTED_SIGNATURE = microsoft.branch("2.4.1");

    /** A view of one token for mapping. Its complete ContentInfo identifies copies of the token. */
    record Timestamp(
            @Nonnull ContentInfo token,
            @Nonnull AlgorithmIdentifier imprintAlgorithm,
            @Nonnull SignerInfo signer,
            @Nullable ASN1Set certificates) {}

    @Nonnull
    static CmsUnsignedAttributes read(
            @Nonnull SignerInfo signer, @Nonnull SignerRole role, @Nonnull CmsLimits limits) {
        var attributes = signer.getUnauthenticatedAttributes();
        if (attributes == null) {
            return new CmsUnsignedAttributes(List.of(), List.of());
        }

        // Decode each unsigned attribute once, including unrelated and malformed entries.
        var timestamps = new ArrayList<Timestamp>();
        var nested = new ArrayList<ContentInfo>();
        for (int i = 0; i < attributes.size() && limits.nextAttribute(); i++) {
            Attribute attribute;
            try {
                attribute = Attribute.getInstance(attributes.getObjectAt(i));
            } catch (RuntimeException unreadable) {
                continue;
            }

            // A nested signer can carry its own time stamp. Stop after one level of signatures.
            var type = attribute.getAttrType();
            if (role == SignerRole.AUTHENTICODE && SPC_NESTED_SIGNATURE.equals(type)) {
                readNestedSignatures(attribute.getAttrValues(), limits, nested);
            } else if (PKCSObjectIdentifiers.id_aa_signatureTimeStampToken.equals(type)
                    || SPC_RFC3161.equals(type)) {
                readTimestamps(attribute.getAttrValues(), limits, timestamps);
            }
        }
        return new CmsUnsignedAttributes(timestamps, nested);
    }

    private static void readNestedSignatures(
            @Nonnull ASN1Set values, @Nonnull CmsLimits limits, @Nonnull List<ContentInfo> nested) {
        for (int i = 0; i < values.size() && limits.nextNestedSignature(); i++) {
            try {
                nested.add(ContentInfo.getInstance(values.getObjectAt(i)));
            } catch (RuntimeException unreadable) {
                // Keep the other readable signatures.
            }
        }
    }

    private static void readTimestamps(
            @Nonnull ASN1Set values,
            @Nonnull CmsLimits limits,
            @Nonnull List<Timestamp> timestamps) {
        for (int i = 0; i < values.size() && limits.nextTimestamp(); i++) {
            try {
                var timestamp = decodeTimestamp(ContentInfo.getInstance(values.getObjectAt(i)));
                if (timestamp != null) {
                    timestamps.add(timestamp);
                }
            } catch (RuntimeException unreadable) {
                // Keep the other readable time stamps.
            }
        }
    }

    @Nullable private static Timestamp decodeTimestamp(@Nonnull ContentInfo token) {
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
