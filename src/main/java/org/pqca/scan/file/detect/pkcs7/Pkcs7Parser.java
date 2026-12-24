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

import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.CliLogger;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.MaterialContext;
import org.pqca.scan.file.material.ObservedCertificate;
import org.pqca.scan.file.material.ObservedCmsSignature;
import org.pqca.scan.file.material.ObservedCmsSignature.SignerRole;

/** Reads certificates, CMS signatures and their RFC 3161 time stamps without verifying them. */
public final class Pkcs7Parser {
    // Bound the number of material components a compact signer set can produce.
    private static final int MAX_SIGNERS = 256;

    private Pkcs7Parser() {}

    /**
     * Recognize the outer ContentInfo from RFC 5652 sections 3 and 5: the id-signedData OID
     * followed by [0] EXPLICIT content. The parser decodes the inner SignedData separately.
     */
    public static boolean isSignedData(@Nonnull ASN1Sequence sequence) {
        return sequence.size() == 2
                && CMSObjectIdentifiers.signedData.equals(sequence.getObjectAt(0))
                && sequence.getObjectAt(1) instanceof ASN1TaggedObject content
                && content.hasContextTag(0)
                && content.isExplicit();
    }

    public static void parse(
            @Nonnull ContentInfo info,
            @Nonnull String format,
            @Nonnull DetectionLocation source,
            @Nonnull FindingLocation location,
            @Nonnull MaterialContext context) {
        // Leave an unreadable envelope unclaimed so other detectors can inspect the input.
        if (!CMSObjectIdentifiers.signedData.equals(info.getContentType())
                || info.getContent() == null) {
            return;
        }
        SignedData signed;
        try {
            signed = SignedData.getInstance(info.getContent());
        } catch (RuntimeException unreadable) {
            return;
        }

        // A time stamp can contribute its own signing certificate and signature.
        var certificates = new ArrayList<X509CertificateHolder>();
        var signatures = new ArrayList<ObservedCmsSignature>();
        readCertificates(signed.getCertificates(), certificates);
        readSignatures(signed.getSignerInfos(), source, signatures, certificates);

        // Keep certificate-only bundles atomic, but never let a bad certificate hide a signer.
        var observed = new ArrayList<ObservedCertificate>();
        for (var holder : certificates) {
            try {
                observed.add(ObservedCertificate.from(holder, format, source));
            } catch (IOException | RuntimeException unreadable) {
                if (signatures.isEmpty()) {
                    return;
                }
            }
        }

        // Report only after decoding, outside the ASN.1 error handlers.
        observed.forEach(certificate -> context.addCertificate(certificate, location));
        signatures.forEach(signature -> context.addCmsSignature(signature, location));
    }

    private static void readSignatures(
            @Nonnull ASN1Set entries,
            @Nonnull DetectionLocation source,
            @Nonnull List<ObservedCmsSignature> signatures,
            @Nonnull List<X509CertificateHolder> certificates) {
        // Limit work even when most entries are malformed.
        if (entries.size() > MAX_SIGNERS) {
            LOG.warn(
                    "{}: reading only the first {} CMS signer entries.",
                    CliLogger.escape(source.filePath()),
                    MAX_SIGNERS);
        }

        // Decode entries independently. A malformed SignerInfo must not discard other signers.
        var limits = new Rfc3161Decoder.Limits();
        for (int i = 0; i < Math.min(entries.size(), MAX_SIGNERS); i++) {
            SignerInfo info;
            ObservedCmsSignature signature;
            try {
                info = SignerInfo.getInstance(entries.getObjectAt(i));
                signature = ObservedCmsSignature.from(info, source, SignerRole.DOCUMENT);
            } catch (IOException | RuntimeException unreadable) {
                continue;
            }
            signatures.add(signature);

            // Only a time stamp with a readable authority signature contributes certificates.
            for (var timestamp : Rfc3161Decoder.timestamps(info, limits)) {
                try {
                    var authority =
                            signature.addTimestamp(
                                    timestamp.token(),
                                    timestamp.imprintAlgorithm(),
                                    timestamp.signer());
                    signatures.add(authority);
                } catch (IOException | RuntimeException unreadable) {
                    continue;
                }
                readCertificates(timestamp.certificates(), certificates);
            }
        }
        limits.warnIfExceeded(source.filePath());
    }

    private static void readCertificates(
            @Nullable ASN1Set set, @Nonnull List<X509CertificateHolder> certificates) {
        if (set == null) {
            return;
        }

        // Decode each certificate independently so one malformed entry cannot hide its siblings.
        for (ASN1Encodable entry : set) {
            try {
                certificates.add(new X509CertificateHolder(Certificate.getInstance(entry)));
            } catch (RuntimeException unreadable) {
                // Report the rest of the set.
            }
        }
    }
}
