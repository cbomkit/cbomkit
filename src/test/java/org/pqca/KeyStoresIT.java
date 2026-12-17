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

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS12PfxPduBuilder;
import org.bouncycastle.pkcs.PKCS12SafeBagBuilder;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.fixture.Pkcs7Bundles;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

class KeyStoresIT {
    @Nonnull private static final List<String> FORMATS = List.of("JKS", "JCEKS", "PKCS12");
    @Nonnull @TempDir Path temp;

    @Test
    void trustAndKeyEntriesKeepTheirAliasesAcrossFormatsAndMergedCertificates() throws Exception {
        Path root = Files.createDirectory(temp.resolve("stores"));
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        KeyPair issuer = generator.generateKeyPair();
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair subject = generator.generateKeyPair();
        var ca = certificate("ca", issuer, issuer);
        var leaf = certificate("service", subject, issuer);
        String password = UUID.randomUUID().toString();
        for (String type : FORMATS) {
            KeyStore store = KeyStore.getInstance(type);
            store.load(null, null);
            store.setCertificateEntry("anchor", ca);
            store.setKeyEntry(
                    "server",
                    subject.getPrivate(),
                    password.toCharArray(),
                    new X509Certificate[] {leaf, ca});
            try (var output = Files.newOutputStream(root.resolve("store-" + type))) {
                store.store(output, type.equals("PKCS12") ? null : password.toCharArray());
            }
        }
        Files.writeString(root.resolve("ca.pem"), Pkcs7Bundles.pem("CERTIFICATE", ca.getEncoded()));

        // A custom trust path cannot promote the private-key chain in the same store.
        JsonNode report = scan(temp, "dir", root.toString(), "stores.json", "--trust-store", "store-JKS");
        assertFalse(log(temp).contains("skipped encrypted PKCS#12"));
        assertFalse(report.toString().contains("unreadable"));
        String privateBytes = Base64.getEncoder().encodeToString(subject.getPrivate().getEncoded());
        for (String secret : List.of(password, privateBytes)) {
            assertFalse(report.toString().contains(secret));
            assertFalse(log(temp).contains(secret));
        }

        var components = byReference(report);
        var certificates =
                components.values().stream()
                        .filter(c -> c.at("/cryptoProperties/assetType").asText().equals("certificate"))
                        .toList();
        assertEquals(2, certificates.size());
        for (var certificate : certificates) {
            var properties = certificate.at("/cryptoProperties/certificateProperties");
            boolean isCa = properties.path("subjectName").asText().equals("CN=ca");
            var signature = components.get(properties.get("signatureAlgorithmRef").asText());
            assertEquals("ECDSA-secp384r1-SHA-256", signature.get("name").asText());
            assertEquals(isCa, certificate.path("properties").findValuesAsText("name")
                    .contains("cbomkit:trustAnchor"));
            Set<String> contexts = new HashSet<>();
            for (var occurrence : certificate.at("/evidence/occurrences")) {
                if (occurrence.path("location").asText().equals("ca.pem")) {
                    assertTrue(isCa);
                    contexts.add("PEM");
                } else {
                    assertFalse(occurrence.has("line"));
                    contexts.add(occurrence.get("additionalContext").asText());
                }
            }
            for (String type : FORMATS) {
                assertTrue(contexts.contains(type + " PrivateKeyEntry: server"));
                assertEquals(isCa, contexts.contains(type + " trustedCertEntry: anchor"));
            }
            assertEquals(isCa ? 7 : 3, contexts.size());
        }

        var keys =
                components.values().stream()
                        .map(c -> c.at("/cryptoProperties/relatedCryptoMaterialProperties"))
                        .filter(k -> k.path("type").asText().equals("private-key"))
                        .toList();
        assertEquals(3, keys.size());
        for (var key : keys) {
            assertFalse(key.has("value"));
            assertEquals(
                    "EC-secp256r1", components.get(key.get("algorithmRef").asText()).get("name").asText());
        }
    }

    @Test
    void encryptedContentsWarnAtTheirSourceAndLeaveReadableCertificatesVisible() throws Exception {
        Path root = Files.createDirectory(temp.resolve("encrypted"));
        var hidden = Pkcs7Bundles.certificate("hidden");
        var visible = Pkcs7Bundles.certificate("visible");
        var encryptor =
                new JcePKCSPBEOutputEncryptorBuilder(NISTObjectIdentifiers.id_aes256_CBC)
                        .setProvider(new BouncyCastleProvider())
                        .build(UUID.randomUUID().toString().toCharArray());
        var mixed =
                new PKCS12PfxPduBuilder()
                        .addEncryptedData(encryptor, new PKCS12SafeBagBuilder(hidden).build())
                        .addData(new PKCS12SafeBagBuilder(visible).build())
                        .build(null, null);
        Files.write(root.resolve("mixed.p12"), mixed.getEncoded());

        // Even an empty password encrypts the certificates in a JDK PKCS#12 store.
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry("hidden", new JcaX509CertificateConverter().getCertificate(hidden));
        var bytes = new ByteArrayOutputStream();
        store.store(bytes, new char[0]);
        String encoded = Base64.getEncoder().encodeToString(bytes.toByteArray());
        Files.writeString(root.resolve("secret.yaml"), "kind: Secret\ndata:\n  store: " + encoded);

        Path output = temp.resolve("report.json");
        assertEquals(
                0,
                invoke(temp, Map.of(), "scan", "dir", root.toString(),
                        "--spec-version", "1.6", "-o", output.toString()),
                () -> log(temp));
        var report = readReport(output, Version.VERSION_16);
        assertReferences(report);
        assertEquals(List.of("CN=visible"), report.findValuesAsText("subjectName"));
        assertFalse(report.toString().contains("unreadable"));
        assertFalse(report.toString().contains("credential@"));
        String diagnostics = log(temp);
        assertTrue(diagnostics.contains("mixed.p12: skipped encrypted PKCS#12"), diagnostics);
        assertTrue(diagnostics.contains("secret.yaml:3: skipped encrypted PKCS#12"), diagnostics);
        assertFalse(diagnostics.contains(encoded));
    }

    @Test
    void selfIssuedCertificateDoesNotInheritAnUnverifiedCurve() throws Exception {
        Path root = Files.createDirectory(temp.resolve("rollover"));
        var generator = KeyPairGenerator.getInstance("EC");
        var rollover = certificate("ca", generator.generateKeyPair(), generator.generateKeyPair());
        Files.write(root.resolve("rollover.der"), rollover.getEncoded());
        var components = byReference(scan(temp, "dir", root.toString(), "rollover.json"));
        var properties =
                components.values().stream()
                        .map(c -> c.at("/cryptoProperties/certificateProperties"))
                        .filter(JsonNode::isObject)
                        .findFirst()
                        .orElseThrow();
        var signature = components.get(properties.get("signatureAlgorithmRef").asText());
        assertEquals("ECDSA-SHA-256", signature.get("name").asText());
    }

    @Nonnull
    private static X509Certificate certificate(
            @Nonnull String subject, @Nonnull KeyPair pair, @Nonnull KeyPair issuer) throws Exception {
        Date now = new Date();
        var holder =
                new JcaX509v3CertificateBuilder(
                                new X500Name("CN=ca"),
                                pair == issuer ? BigInteger.ONE : BigInteger.TWO,
                                now,
                                new Date(now.getTime() + 86_400_000L),
                                new X500Name("CN=" + subject),
                                pair.getPublic())
                        .build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuer.getPrivate()));
        return new JcaX509CertificateConverter().getCertificate(holder);
    }
}
