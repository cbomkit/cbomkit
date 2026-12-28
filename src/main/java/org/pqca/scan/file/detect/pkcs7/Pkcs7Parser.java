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

import com.ibm.mapper.model.material.DigestMaterial;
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
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.MaterialContext;
import org.pqca.scan.file.material.ObservedCertificate;
import org.pqca.scan.file.material.ObservedCmsSignature;
import org.pqca.scan.file.material.ObservedCmsSignature.SignerRole;

/** Reads certificates, CMS signatures and their RFC 3161 time stamps without verifying them. */
public final class Pkcs7Parser {
    private Pkcs7Parser() {}

    /** The source and traversal state shared by signers in one CMS block or PE image. */
    private record Input(
            @Nonnull String format,
            @Nonnull DetectionLocation source,
            @Nonnull FindingLocation location,
            @Nonnull CmsLimits limits,
            @Nonnull List<ContentInfo> nested) {
        Input(
                @Nonnull String format,
                @Nonnull DetectionLocation source,
                @Nonnull FindingLocation location) {
            this(format, source, location, new CmsLimits(source.filePath()), new ArrayList<>());
        }
    }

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
        var signed = signedData(info);
        if (signed == null) {
            return;
        }

        // Each standalone CMS block gets its own parsing limits.
        var input = new Input(format, source, location);
        readSignatures(signed, SignerRole.DOCUMENT, null, input, context);
    }

    public static void parseAuthenticode(
            @Nonnull List<ContentInfo> entries,
            @Nonnull DetectionLocation source,
            @Nonnull MaterialContext context) {
        // Read the table first, then only the signatures directly nested in its signers.
        var input = new Input("DER", source, FindingLocation.wholeFile());
        readAuthenticode(entries, SignerRole.AUTHENTICODE, input, context);
        readAuthenticode(input.nested(), SignerRole.NESTED_AUTHENTICODE, input, context);
    }

    private static void readAuthenticode(
            @Nonnull List<ContentInfo> entries,
            @Nonnull SignerRole role,
            @Nonnull Input input,
            @Nonnull MaterialContext context) {
        for (var entry : entries) {
            // Require a PE signature, even when a different SignedData fits the entry.
            var signed = signedData(entry);
            if (signed == null || signed.getSignerInfos().size() == 0) {
                continue;
            }
            var image = PeImageData.decode(signed.getEncapContentInfo());
            if (image == null) {
                continue;
            }

            // The PE digest belongs only to the signers of this particular SignedData.
            readSignatures(signed, role, image.fileDigest(input.source()), input, context);
        }
    }

    @Nullable private static SignedData signedData(@Nonnull ContentInfo info) {
        if (!CMSObjectIdentifiers.signedData.equals(info.getContentType())
                || info.getContent() == null) {
            return null;
        }
        try {
            return SignedData.getInstance(info.getContent());
        } catch (RuntimeException unreadable) {
            return null;
        }
    }

    private static void readSignatures(
            @Nonnull SignedData signed,
            @Nonnull SignerRole role,
            @Nullable DigestMaterial fileDigest,
            @Nonnull Input input,
            @Nonnull MaterialContext context) {
        // Decode entries independently. A malformed SignerInfo must not discard other signers.
        boolean hasSigner = false;
        var entries = signed.getSignerInfos();
        for (int i = 0; i < entries.size() && input.limits().nextSigner(); i++) {
            SignerInfo info;
            try {
                info = SignerInfo.getInstance(entries.getObjectAt(i));
            } catch (RuntimeException unreadable) {
                continue;
            }

            // A nested signature is independent of whether the parent signer can be mapped.
            var attributes = CmsUnsignedAttributes.read(info, role, input.limits());
            if (role == SignerRole.AUTHENTICODE) {
                input.nested().addAll(attributes.nestedSignatures());
            }

            // Keep the PE file digest separate from the signer's CMS content digest.
            ObservedCmsSignature signature;
            try {
                signature = ObservedCmsSignature.from(info, input.source(), role);
            } catch (IOException | RuntimeException unreadable) {
                continue;
            }
            if (fileDigest != null) {
                signature.signature().addDigest(fileDigest);
            }

            // Attach any readable time stamps before handing the signature to the context.
            readTimestamps(attributes, signature, input, context);
            context.addCmsSignature(signature, input.location());
            hasSigner = true;
        }

        // A certificate-only bundle must be mapped in full before claiming its location.
        readCertificates(signed.getCertificates(), input, hasSigner, context);
    }

    private static void readTimestamps(
            @Nonnull CmsUnsignedAttributes attributes,
            @Nonnull ObservedCmsSignature signature,
            @Nonnull Input input,
            @Nonnull MaterialContext context) {
        for (var timestamp : attributes.timestamps()) {
            // Only a time stamp with a readable authority signature contributes certificates.
            ObservedCmsSignature authority;
            try {
                authority =
                        signature.addTimestamp(
                                timestamp.token(),
                                timestamp.imprintAlgorithm(),
                                timestamp.signer());
            } catch (IOException | RuntimeException unreadable) {
                continue;
            }

            // Keep reporting outside the ASN.1 error handler.
            context.addCmsSignature(authority, input.location());
            readCertificates(timestamp.certificates(), input, true, context);
        }
    }

    private static void readCertificates(
            @Nullable ASN1Set set,
            @Nonnull Input input,
            boolean hasSigner,
            @Nonnull MaterialContext context) {
        if (set == null) {
            return;
        }

        // Defer reporting only when the bundle has no readable signer.
        var bundle = hasSigner ? null : new ArrayList<ObservedCertificate>();
        for (ASN1Encodable entry : set) {
            // Skip unsupported certificate choices and unreadable ASN.1 entries independently.
            X509CertificateHolder holder;
            try {
                holder = new X509CertificateHolder(Certificate.getInstance(entry));
            } catch (RuntimeException unreadable) {
                continue;
            }

            // A mapping failure must not hide a readable signer or its other certificates.
            ObservedCertificate certificate;
            try {
                certificate = ObservedCertificate.from(holder, input.format(), input.source());
            } catch (IOException | RuntimeException unreadable) {
                if (bundle != null) {
                    return;
                }
                continue;
            }
            if (bundle == null) {
                context.addCertificate(certificate, input.location());
            } else {
                bundle.add(certificate);
            }
        }
        if (bundle != null) {
            bundle.forEach(certificate -> context.addCertificate(certificate, input.location()));
        }
    }
}
