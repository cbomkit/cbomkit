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
import static org.pqca.ScanReports.*;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.annotation.Nonnull;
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
import java.util.Set;
import java.util.UUID;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.fixture.Pkcs7Bundles;

class KeyStoresTest {
    @Nonnull private static final List<String> FORMATS = List.of("JKS", "JCEKS", "PKCS12");
    @Nonnull @TempDir Path temp;

    @Test
    void trustAndKeyEntriesKeepTheirAliasesAcrossFormatsAndMergedCertificates() throws Exception {
        // Use a different curve for the issuer so the signature identifies the correct key.
        Path root = Files.createDirectory(temp.resolve("stores"));
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp384r1"));
        KeyPair issuer = generator.generateKeyPair();
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair subject = generator.generateKeyPair();
        var ca = certificate("ca", issuer, issuer);
        var leaf = certificate("service", subject, issuer);

        // Put the same trust and key entries in every supported store format.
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
        JsonNode report =
                CommandResult.scan(
                        "dir", root, temp.resolve("stores.json"), "--trust-store", "store-JKS");
        assertFalse(report.toString().contains("unreadable"));

        String privateBytes = Base64.getEncoder().encodeToString(subject.getPrivate().getEncoded());
        for (String secret : List.of(password, privateBytes)) {
            assertFalse(report.toString().contains(secret));
        }

        // Check how aliases and trust survive merging across stores and standalone files.
        var components = byReference(report);
        var certificates =
                components.values().stream()
                        .filter(c ->
                                c.at("/cryptoProperties/assetType").asText().equals("certificate"))
                        .toList();
        assertEquals(2, certificates.size());
        for (var certificate : certificates) {
            var properties = certificate.at("/cryptoProperties/certificateProperties");
            boolean isCa = properties.path("subjectName").asText().equals("CN=ca");
            var signature = components.get(properties.get("signatureAlgorithmRef").asText());
            assertEquals("ECDSA-secp384r1-SHA-256", signature.get("name").asText());
            assertEquals(
                    isCa,
                    certificate
                            .path("properties")
                            .findValuesAsText("name")
                            .contains("cbomkit:trustAnchor"));

            // Preserve each store alias and distinguish the standalone PEM occurrence.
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

        // Verify that private keys keep their metadata without exposing key material.
        var keys =
                components.values().stream()
                        .map(c -> c.at("/cryptoProperties/relatedCryptoMaterialProperties"))
                        .filter(k -> k.path("type").asText().equals("private-key"))
                        .toList();
        assertEquals(3, keys.size());
        for (var key : keys) {
            assertFalse(key.has("value"));
            assertEquals(
                    "EC-secp256r1",
                    components.get(key.get("algorithmRef").asText()).get("name").asText());
        }
    }

    @Test
    void selfIssuedCertificateDoesNotInheritAnUnverifiedCurve() throws Exception {
        // Give the signer and subject the same name but different keys.
        Path root = Files.createDirectory(temp.resolve("rollover"));
        var generator = KeyPairGenerator.getInstance("EC");
        var rollover = certificate("ca", generator.generateKeyPair(), generator.generateKeyPair());
        Files.write(root.resolve("rollover.der"), rollover.getEncoded());

        // The unverified signature cannot inherit a curve just from the subject name.
        var components = byReference(directory(root));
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
            @Nonnull String subject, @Nonnull KeyPair pair, @Nonnull KeyPair issuer)
            throws Exception {
        Date now = new Date();
        var holder =
                new JcaX509v3CertificateBuilder(
                                new X500Name("CN=ca"),
                                pair == issuer ? BigInteger.ONE : BigInteger.TWO,
                                now,
                                new Date(now.getTime() + 86_400_000L),
                                new X500Name("CN=" + subject),
                                pair.getPublic())
                        .build(
                                new JcaContentSignerBuilder("SHA256withECDSA")
                                        .build(issuer.getPrivate()));

        return new JcaX509CertificateConverter().getCertificate(holder);
    }
}
