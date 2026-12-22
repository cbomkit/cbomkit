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
package org.pqca.scan.file.detect.pem;

import com.ibm.mapper.model.Key;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemReader;
import org.pqca.scan.file.detect.ArmoredBlockLocator.Block;
import org.pqca.scan.file.detect.MaterialContext;
import org.pqca.scan.file.detect.pkcs7.Pkcs7Parser;
import org.pqca.scan.file.material.KeyMapper;
import org.pqca.scan.file.material.ObservedCertificate;
import org.pqca.scan.file.material.OpenSslTrustSettings;

/** Reads a single labeled PEM block, including OpenSSL trust trailers. */
final class PemParser {
    private PemParser() {}

    record TrustedCertificate(
            @Nonnull X509CertificateHolder holder, @Nullable OpenSslTrustSettings trust) {}

    static void parse(
            @Nonnull Block block,
            @Nonnull DetectionLocation source,
            @Nonnull MaterialContext context) {
        // Map the complete block before reserving any of its lines.
        @Nullable Key key = null;
        List<ObservedCertificate> certificates = List.of();
        try {
            switch (block.label()) {
                case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE", "PKCS7", "CMS" ->
                        certificates = readCertificates(block, source);
                default -> key = readKey(block, source);
            }
        } catch (IOException | RuntimeException unreadable) {
            // Leave later blocks and credential matches available.
            return;
        }

        // Preserve the enclosing block's range for every finding.
        if (key != null) {
            context.addKey(key, block.location());
        }
        for (var certificate : certificates) {
            context.addCertificate(certificate, block.location());
        }
    }

    @Nonnull
    private static List<ObservedCertificate> readCertificates(
            @Nonnull Block block, @Nonnull DetectionLocation source) throws IOException {
        // Keep the raw payload for mislabeled bundles and OpenSSL trust trailers.
        @Nullable PemObject pem;
        try (var reader = new PemReader(new StringReader(block.text()))) {
            pem = reader.readPemObject();
        }
        if (pem == null) {
            return List.of();
        }

        // Only the plain CERTIFICATE label can hold either a certificate or a bundle.
        byte[] content = pem.getContent();
        return switch (pem.getType()) {
            case "CERTIFICATE" ->
                    ObservedCertificate.bundle(certificateOrBundle(content), "PEM", source);
            case "TRUSTED CERTIFICATE" -> {
                var certificate = trustedCertificate(content);
                yield List.of(
                        ObservedCertificate.from(
                                certificate.holder(), "PEM", source, certificate.trust()));
            }
            case "X509 CERTIFICATE" ->
                    List.of(
                            ObservedCertificate.from(
                                    new X509CertificateHolder(content), "PEM", source));
            case "PKCS7", "CMS" ->
                    ObservedCertificate.bundle(
                            Pkcs7Parser.certificates(ContentInfo.getInstance(content)),
                            "PEM",
                            source);
            default -> List.of();
        };
    }

    @Nullable private static Key readKey(@Nonnull Block block, @Nonnull DetectionLocation source)
            throws IOException {
        // Bouncy Castle decodes key envelopes and requests, including legacy encryption headers.
        try (var parser = new PEMParser(new StringReader(block.text()))) {
            return switch (parser.readObject()) {
                case PEMKeyPair pair ->
                        KeyMapper.privateKey(pair.getPrivateKeyInfo(), "PEM", source);
                case PrivateKeyInfo info -> KeyMapper.privateKey(info, "PEM", source);
                case SubjectPublicKeyInfo info -> KeyMapper.publicKey(info, source);
                case PKCS10CertificationRequest request ->
                        KeyMapper.requestKey(request.toASN1Structure(), source).orElse(null);
                case PKCS8EncryptedPrivateKeyInfo info ->
                        KeyMapper.encryptedPrivateKey(info.getEncryptionAlgorithm(), "PEM", source);
                case PEMEncryptedKeyPair pair ->
                        LegacyPemKeyMapper.privateKey(block.label(), pair.getDekAlgName(), source);
                case null, default -> null;
            };
        }
    }

    /** A certificate, or the certificate set of a PKCS#7 bundle, as a CERTIFICATE block holds. */
    @Nonnull
    private static List<X509CertificateHolder> certificateOrBundle(@Nonnull byte[] der)
            throws IOException {
        if (ASN1Primitive.fromByteArray(der) instanceof ASN1Sequence sequence
                && sequence.size() == 2
                && CMSObjectIdentifiers.signedData.equals(sequence.getObjectAt(0))) {
            return Pkcs7Parser.certificates(ContentInfo.getInstance(sequence));
        }

        return List.of(new X509CertificateHolder(der));
    }

    /** Like a malformed extension, unreadable trust settings must not hide the certificate. */
    @Nonnull
    static TrustedCertificate trustedCertificate(@Nonnull byte[] content) throws IOException {
        try (ASN1InputStream input = new ASN1InputStream(content)) {
            // Read the signed certificate independently of the trailing OpenSSL metadata.
            @Nullable ASN1Primitive certificate = input.readObject();
            if (certificate == null) {
                throw new IOException("Empty trusted certificate block");
            }
            var holder = new X509CertificateHolder(Certificate.getInstance(certificate));

            // Preserve the certificate even when the trust settings are malformed.
            @Nullable OpenSslTrustSettings trust;
            try {
                trust = trustSettings(input.readObject());
            } catch (IOException | RuntimeException malformed) {
                trust = OpenSslTrustSettings.UNREADABLE;
            }

            return new TrustedCertificate(holder, trust);
        }
    }

    /**
     * OpenSSL's {@code X509_CERT_AUX}, whose fields are all optional but must appear in this order:
     * {@code trust SEQUENCE OF OBJECT IDENTIFIER}, {@code reject [0] IMPLICIT SEQUENCE OF OBJECT
     * IDENTIFIER}, {@code alias UTF8String}, {@code keyid OCTET STRING} and {@code other [1]
     * IMPLICIT SEQUENCE OF AlgorithmIdentifier}. Only the first two carry a trust decision.
     *
     * @throws IllegalArgumentException for a field OpenSSL's trust store would reject
     */
    @Nullable private static OpenSslTrustSettings trustSettings(@Nullable ASN1Primitive aux) {
        if (aux == null) {
            return null;
        }

        // Track field order to reject duplicate or misplaced trust settings.
        @Nullable List<ASN1ObjectIdentifier> trusted = null;
        @Nullable List<ASN1ObjectIdentifier> rejected = null;
        int position = 0;
        for (ASN1Encodable field : ASN1Sequence.getInstance(aux)) {
            int order = auxField(field);
            if (order < position) {
                throw new IllegalArgumentException("Unexpected X509_AUX field");
            }
            position = order + 1;
            if (order == 0) {
                trusted = purposes((ASN1Sequence) field);
            } else if (order == 1) {
                rejected = purposes(ASN1Sequence.getInstance((ASN1TaggedObject) field, false));
            }
        }

        return trusted == null && rejected == null
                ? null
                : OpenSslTrustSettings.of(trusted, rejected);
    }

    /** The position of a field in {@code X509_CERT_AUX}, or -1 if it is not one of them. */
    private static int auxField(@Nonnull ASN1Encodable field) {
        return switch (field) {
            case ASN1Sequence ignored -> 0;
            case ASN1TaggedObject tagged when tagged.hasContextTag(0) -> 1;
            case ASN1UTF8String ignored -> 2;
            case ASN1OctetString ignored -> 3;
            case ASN1TaggedObject tagged when tagged.hasContextTag(1) -> 4;
            default -> -1;
        };
    }

    @Nonnull
    private static List<ASN1ObjectIdentifier> purposes(@Nonnull ASN1Sequence identifiers) {
        List<ASN1ObjectIdentifier> purposes = new ArrayList<>(identifiers.size());
        for (ASN1Encodable identifier : identifiers) {
            purposes.add(ASN1ObjectIdentifier.getInstance(identifier));
        }

        return List.copyOf(purposes);
    }
}
