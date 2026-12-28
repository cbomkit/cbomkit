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
package org.pqca.fixture;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPOutputStream;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Generate certificate chains and the matching offline CCADB records for scan and policy tests. */
public final class IssuerCertificates {
    private IssuerCertificates() {}

    public record Identity(X500Name name, KeyPair key) {}

    public static Identity identity(String name, String curve) throws Exception {
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return new Identity(new X500Name("CN=" + name), generator.generateKeyPair());
    }

    public static X509CertificateHolder issue(Identity subject, Identity issuer, int serial)
            throws Exception {
        return issue(subject, issuer, serial, subject);
    }

    public static X509CertificateHolder issue(
            Identity subject, Identity issuer, int serial, Identity subjectId) throws Exception {
        return issue(subject, issuer, serial, subjectId, false);
    }

    public static X509CertificateHolder issueCa(Identity subject, Identity issuer, int serial)
            throws Exception {
        return issue(subject, issuer, serial, subject, true);
    }

    private static X509CertificateHolder issue(
            Identity subject, Identity issuer, int serial, Identity subjectId, boolean ca)
            throws Exception {
        // Build the certificate with the subject's actual public key.
        var builder =
                new JcaX509v3CertificateBuilder(
                        issuer.name(),
                        BigInteger.valueOf(serial),
                        new Date(0),
                        new Date(86_400_000L),
                        subject.name(),
                        subject.key().getPublic());

        // Allow a different key to supply the subject identifier for mismatch cases.
        var ids = new JcaX509ExtensionUtils();
        builder.addExtension(
                Extension.subjectKeyIdentifier,
                false,
                ids.createSubjectKeyIdentifier(subjectId.key().getPublic()));
        builder.addExtension(
                Extension.authorityKeyIdentifier,
                false,
                ids.createAuthorityKeyIdentifier(issuer.key().getPublic()));

        // Give intermediate CAs a path length so both forms of basic constraints are exercised.
        if (ca) {
            builder.addExtension(
                    Extension.basicConstraints,
                    true,
                    subject.equals(issuer) ? new BasicConstraints(true) : new BasicConstraints(0));
        }
        return builder.build(
                new JcaContentSignerBuilder("SHA256withECDSA").build(issuer.key().getPrivate()));
    }

    public static String fingerprint(X509CertificateHolder holder) throws Exception {
        return HexFormat.of()
                .formatHex(MessageDigest.getInstance("SHA-256").digest(holder.getEncoded()));
    }

    public static Map<String, Object> entry(
            X509CertificateHolder cert, List<String> roots, List<String> intermediates)
            throws Exception {
        var ski = SubjectKeyIdentifier.fromExtensions(cert.getExtensions());
        return Map.of(
                "sha256",
                fingerprint(cert),
                "subject",
                cert.getSubject().getEncoded(),
                "spki",
                cert.getSubjectPublicKeyInfo().getEncoded(),
                "ski",
                HexFormat.of().formatHex(ski.getKeyIdentifier()),
                "roots",
                roots,
                "intermediates",
                intermediates);
    }

    public static Path snapshot(Path file, List<Map<String, Object>> entries) throws IOException {
        try (var stream = new GZIPOutputStream(Files.newOutputStream(file))) {
            new ObjectMapper()
                    .writeValue(stream, Map.of("date", "2025-01-02", "certificates", entries));
        }
        return file;
    }
}
