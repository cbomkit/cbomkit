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
package org.pqca;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.PackagedCliIT.*;

import jakarta.annotation.Nonnull;

import com.fasterxml.jackson.databind.JsonNode;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.fixture.Pkcs7Bundles;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

class CertificateFieldsIT {
    @Nonnull @TempDir Path temp;

    @Test
    void chainReportsOnlyStatedExtensionsAndUsesIssuerKeySizes() throws Exception {
        var rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(4096);
        KeyPair root = rsa.generateKeyPair();
        rsa.initialize(2048);
        KeyPair ca = rsa.generateKeyPair();
        KeyPair leaf = KeyPairGenerator.getInstance("EC").generateKeyPair();
        Path files = Files.createDirectory(temp.resolve("certificates"));
        Files.write(files.resolve("root.crt"), issue("root", root, "root", root, 1));
        Files.write(files.resolve("ca.crt"), issue("ca", ca, "root", root, 2));
        byte[] service = issue("service", leaf, "ca", ca, 0x80ab);
        Files.writeString(files.resolve("service.pem"), Pkcs7Bundles.pem("CERTIFICATE", service));
        Files.write(files.resolve("bare.der"), Pkcs7Bundles.certificate("bare").getEncoded());

        JsonNode report = scan(temp, "dir", files.toString(), "certificates.json");
        var components = byReference(report);
        var certificates = new HashMap<String, JsonNode>();
        for (var component : components.values()) {
            var properties = component.at("/cryptoProperties/certificateProperties");
            if (properties.isObject()) {
                certificates.put(properties.get("subjectName").asText(), properties);
            }
        }
        assertEquals(4, certificates.size());
        var anchor = certificates.get("CN=root");
        var intermediate = certificates.get("CN=ca");
        var target = certificates.get("CN=service");
        assertEquals("01", anchor.get("serialNumber").asText());
        assertEquals("80AB", target.get("serialNumber").asText());
        assertEquals("pem", target.get("certificateFileExtension").asText());
        assertFalse(certificates.get("CN=bare").has("certificateExtensions"));
        assertEquals("CA:TRUE", extensions(anchor).get("basicConstraints"));
        assertEquals("CA:TRUE, pathlen:0", extensions(intermediate).get("basicConstraints"));
        assertEquals("keyCertSign, cRLSign", extensions(intermediate).get("keyUsage"));
        assertEquals("CA:FALSE", extensions(target).get("basicConstraints"));
        assertEquals("serverAuth, clientAuth", extensions(target).get("extendedKeyUsage"));
        assertEquals("DNS:service.test, IP:192.0.2.1", extensions(target).get("subjectAlternativeName"));
        assertEquals("digitalSignature", extensions(target).get("keyUsage"));
        var ids = new JcaX509ExtensionUtils();
        String caId = HexFormat.of().withUpperCase().formatHex(
                ids.createSubjectKeyIdentifier(ca.getPublic()).getKeyIdentifier());
        assertEquals(caId, extensions(intermediate).get("subjectKeyIdentifier"));
        assertEquals(caId, extensions(target).get("authorityKeyIdentifier"));

        var issuer4096 = components.get(intermediate.get("signatureAlgorithmRef").asText());
        var issuer2048 = components.get(target.get("signatureAlgorithmRef").asText());
        assertEquals("RSA-PKCS1-1.5-SHA-256-4096", issuer4096.get("name").asText());
        assertEquals("RSA-PKCS1-1.5-SHA-256-2048", issuer2048.get("name").asText());
        assertEquals(
                "2048",
                issuer2048.at("/cryptoProperties/algorithmProperties/parameterSetIdentifier").asText());

        var jdk =
                (X509Certificate)
                        CertificateFactory.getInstance("X.509")
                                .generateCertificate(new ByteArrayInputStream(service));
        var digest = MessageDigest.getInstance("SHA-256");
        assertEquals("SHA-256", target.at("/fingerprint/alg").asText());
        assertEquals(
                HexFormat.of().formatHex(digest.digest(jdk.getTBSCertificate())),
                target.at("/fingerprint/content").asText());
        var key = components.get(target.get("subjectPublicKeyRef").asText());
        assertEquals(
                HexFormat.of().formatHex(digest.digest(leaf.getPublic().getEncoded())),
                key.at("/cryptoProperties/relatedCryptoMaterialProperties/fingerprint/content").asText());

        Path legacy = temp.resolve("legacy.json");
        assertEquals(
                0,
                invoke(temp, Map.of(), "scan", "dir", files.toString(),
                        "--spec-version", "1.6", "-o", legacy.toString()),
                () -> log(temp));
        JsonNode old = readReport(legacy, Version.VERSION_16);
        assertReferences(old);
        assertEquals(4, old.findValues("certificateProperties").size());
        for (String field :
                List.of("serialNumber", "certificateExtensions", "fingerprint", "certificateFileExtension")) {
            assertTrue(old.path("components").findValues(field).isEmpty(), field);
        }
    }

    @Test
    void malformedExtensionKeepsOtherFieldsAndVerifiedDsaSignature() throws Exception {
        var dsa = KeyPairGenerator.getInstance("DSA");
        dsa.initialize(2048);
        var pair = dsa.generateKeyPair();
        var name = new X500Name("CN=signer");
        Date now = new Date();
        var builder =
                new JcaX509v3CertificateBuilder(
                        name, BigInteger.ONE, now, new Date(now.getTime() + 86_400_000L),
                        name, pair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new byte[] {0x30, 0x01});
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        var certificate =
                builder.build(new JcaContentSignerBuilder("SHA256withDSA").build(pair.getPrivate()));
        Path files = Files.createDirectory(temp.resolve("certificates"));
        Files.write(files.resolve("signer.der"), certificate.getEncoded());

        JsonNode report = scan(temp, "dir", files.toString(), "signer.json");
        var properties = report.findValues("certificateProperties").getFirst();
        assertEquals(Map.of("keyUsage", "digitalSignature"), extensions(properties));
        var signature = byReference(report).get(properties.get("signatureAlgorithmRef").asText());
        assertEquals("DSA-2048-SHA-256", signature.get("name").asText());
    }

    @Nonnull
    private static Map<String, String> extensions(@Nonnull JsonNode properties) {
        Map<String, String> values = new HashMap<>();
        for (var extension : properties.path("certificateExtensions")) {
            values.put(extension.get("commonExtensionName").asText(),
                    extension.get("commonExtensionValue").asText());
        }
        return values;
    }

    @Nonnull
    private static byte[] issue(
            @Nonnull String subject, @Nonnull KeyPair pair, @Nonnull String issuer,
            @Nonnull KeyPair signer, int serial)
            throws Exception {
        Date now = new Date();
        var builder =
                new JcaX509v3CertificateBuilder(
                        new X500Name("CN=" + issuer),
                        BigInteger.valueOf(serial),
                        now,
                        new Date(now.getTime() + 86_400_000L),
                        new X500Name("CN=" + subject),
                        pair.getPublic());
        var ids = new JcaX509ExtensionUtils();
        builder.addExtension(Extension.subjectKeyIdentifier, false,
                ids.createSubjectKeyIdentifier(pair.getPublic()));
        builder.addExtension(Extension.authorityKeyIdentifier, false,
                ids.createAuthorityKeyIdentifier(signer.getPublic()));
        if (subject.equals("service")) {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
            builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            builder.addExtension(Extension.extendedKeyUsage, false,
                    new ExtendedKeyUsage(new KeyPurposeId[] {
                            KeyPurposeId.id_kp_serverAuth, KeyPurposeId.id_kp_clientAuth
                    }));
            builder.addExtension(Extension.subjectAlternativeName, false,
                    new GeneralNames(new GeneralName[] {
                            new GeneralName(GeneralName.dNSName, "service.test"),
                            new GeneralName(GeneralName.iPAddress, "192.0.2.1")
                    }));
        } else {
            builder.addExtension(Extension.basicConstraints, true,
                    subject.equals("root") ? new BasicConstraints(true) : new BasicConstraints(0));
            builder.addExtension(Extension.keyUsage, true,
                    new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        }
        return builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(signer.getPrivate()))
                .getEncoded();
    }
}
