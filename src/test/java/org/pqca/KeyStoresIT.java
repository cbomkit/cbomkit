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
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.fixture.Pkcs7Bundles;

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
                store.store(output, password.toCharArray());
            }
        }
        Files.writeString(root.resolve("ca.pem"), Pkcs7Bundles.pem("CERTIFICATE", ca.getEncoded()));

        JsonNode locked = scan(temp, "dir", root.toString(), "locked.json");
        assertUnreadable(locked);

        String wrong = UUID.randomUUID().toString();
        Path legacy = temp.resolve("wrong.json");
        assertEquals(
                0,
                invoke(
                        temp, Map.of("CBOMKIT_PKCS12_PASSWORD", wrong),
                        "scan", "dir", root.toString(), "--spec-version", "1.6", "-o", legacy.toString()),
                () -> log(temp));
        JsonNode failed = readReport(legacy, Version.VERSION_16);
        assertReferences(failed);
        assertUnreadable(failed);
        assertFalse(failed.toString().contains(wrong));
        assertFalse(log(temp).contains(wrong));

        Path output = temp.resolve("unlocked.json");
        assertEquals(
                0,
                invoke(temp, "dir", root.toString(), output, Map.of("CBOMKIT_PKCS12_PASSWORD", password)),
                () -> log(temp));
        JsonNode report = readReport(output, Version.VERSION_17);
        assertReferences(report);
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
            assertEquals(
                    isCa ? "ECDSA-secp384r1-SHA-256" : "ECDSA-SHA-256",
                    signature.get("name").asText());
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

    private static void assertUnreadable(@Nonnull JsonNode report) {
        var unreadable =
                byReference(report).values().stream()
                        .filter(c -> c.path("name").asText().equals("store-PKCS12"))
                        .findFirst()
                        .orElseThrow();
        assertEquals("pkcs12", unreadable.at("/data/0/name").asText());
        assertEquals("unreadable", unreadable.at("/data/0/contents/properties/0/value").asText());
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
