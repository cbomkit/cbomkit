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
import com.ibm.mapper.model.Sha256Fingerprint;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.scan.file.detect.mapping.KeyMapper;

/** Maps an X.509 certificate together with any trust settings supplied by its container. */
public final class CertificateMapper {
    // RFC 2253 would print these common attributes as encoded values.
    @Nonnull
    private static final Map<String, String> DN_KEYWORDS =
            Map.of(
                    "1.2.840.113549.1.9.1", "EMAILADDRESS",
                    "2.5.4.5", "SERIALNUMBER",
                    "2.5.4.41", "NAME",
                    "0.9.2342.19200300.100.1.25", "DC",
                    "0.9.2342.19200300.100.1.1", "UID");

    private CertificateMapper() {}

    /** Map every certificate before the detector claims the bundle's location. */
    @Nonnull
    public static List<ObservedCertificate> bundle(
            @Nonnull List<X509CertificateHolder> holders,
            @Nonnull String format,
            @Nonnull DetectionLocation location)
            throws IOException {
        var certificates = new ArrayList<ObservedCertificate>(holders.size());
        for (var holder : holders) {
            certificates.add(observed(holder, format, location, null));
        }
        return certificates;
    }

    @Nonnull
    public static ObservedCertificate observed(
            @Nonnull X509CertificateHolder holder,
            @Nonnull String format,
            @Nonnull DetectionLocation location,
            @Nullable OpenSslTrust trust)
            throws IOException {
        return new ObservedCertificate(certificate(holder, format, location, trust), holder, false);
    }

    @Nonnull
    public static Certificate certificate(
            @Nonnull X509CertificateHolder holder,
            @Nonnull String format,
            @Nonnull DetectionLocation location)
            throws IOException {
        return certificate(holder, format, location, null);
    }

    /** Local trust settings contribute to the certificate's component identity. */
    @Nonnull
    private static Certificate certificate(
            @Nonnull X509CertificateHolder holder,
            @Nonnull String format,
            @Nonnull DetectionLocation location,
            @Nullable OpenSslTrust trust)
            throws IOException {
        // CycloneDX fingerprints only the signed portion.
        PublicKey subject = KeyMapper.publicKey(holder.getSubjectPublicKeyInfo(), location);
        byte[] tbs = holder.toASN1Structure().getTBSCertificate().getEncoded(ASN1Encoding.DER);

        // The component identity also accounts for local trust settings.
        Certificate certificate =
                Certificate.builder(location)
                        .identity(CertificateIdentity.of(holder, trust))
                        .fingerprint(Sha256Fingerprint.of(tbs))
                        .subjectName(name(holder.getSubject()))
                        .issuerName(name(holder.getIssuer()))
                        .serialNumber(holder.getSerialNumber())
                        .notValidBefore(holder.getNotBefore().toInstant())
                        .notValidAfter(holder.getNotAfter().toInstant())
                        .certificateFormat(format)
                        .certificateFileExtension(CertificateFields.fileExtension(location))
                        .extensions(CertificateFields.extensions(holder))
                        .subjectPublicKey(subject)
                        .signatureAlgorithm(CertificateSignature.algorithm(holder, location))
                        .build();

        OpenSslTrustSettings.describe(certificate, holder, trust);
        return certificate;
    }

    @Nonnull
    private static String name(@Nonnull X500Name name) throws IOException {
        return new X500Principal(name.getEncoded()).getName(X500Principal.RFC2253, DN_KEYWORDS);
    }
}
