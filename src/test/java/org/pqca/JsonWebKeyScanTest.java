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
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.bouncycastle.cert.X509CertificateHolder;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.pqca.fixture.JsonWebKeys;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.image.ImageScanner;

class JsonWebKeyScanTest {
    @Nonnull @TempDir Path temp;

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void jwksAndSingleKeysMatchInDirectoryAndImageWithoutCredentials(Version version)
            throws Exception {
        KeyPair ed = JsonWebKeys.pair("Ed25519");
        var edKey = JsonWebKeys.jwk(ed, false);
        edKey.put("kid", "ed-1");
        byte[] hmac = new byte[32];
        new SecureRandom().nextBytes(hmac);
        var secret = JsonWebKeys.secret(hmac);
        secret.put("alg", "HS256");
        secret.put("kid", "shared");
        String set =
                JSON.writerWithDefaultPrettyPrinter()
                        .writeValueAsString(Map.of("keys", List.of(edKey, secret)));
        var private384 = JsonWebKeys.jwk(JsonWebKeys.pair("secp384r1"), true);
        private384.put("use", "enc");
        var files =
                Map.of(
                        "etc/jwks.json", set.getBytes(StandardCharsets.UTF_8),
                        // The same public key again, alone, and an EC private key in a nested
                        // setting.
                        "srv/ed25519.jwk", JSON.writeValueAsBytes(JsonWebKeys.jwk(ed, false)),
                        "srv/app.json",
                                JSON.writeValueAsBytes(
                                        Map.of("settings", Map.of("decryptionKey", private384))));
        Path root = Files.createDirectory(temp.resolve("root"));
        for (var file : files.entrySet()) {
            Files.createDirectories(root.resolve(file.getKey()).getParent());
            Files.write(root.resolve(file.getKey()), file.getValue());
        }
        Path layout = temp.resolve("layout");
        OciImages.write(layout, files);
        JsonNode directory = directory(root, version);
        JsonNode image = scan(new ImageScanner(), layout, version);
        assertEquals(graph(directory), graph(image));

        for (JsonNode report : List.of(directory, image)) {
            var components = byReference(report);
            String json = report.toString();
            assertFalse(json.contains("credential@"), json);
            for (String value :
                    List.of(
                            (String) secret.get("k"),
                            (String) private384.get("d"),
                            "shared",
                            "ed-1")) {
                assertFalse(json.contains(value));
            }
            var keys = keys(components);
            assertEquals(Set.of("public-key", "secret-key", "private-key"), keys.keySet());

            // Both copies of the Ed25519 key share one value and one algorithm.
            var publicKeys = keys.get("public-key");
            assertEquals(2, publicKeys.size());
            assertEquals(
                    publicKeys.get(0).at("/cryptoProperties/relatedCryptoMaterialProperties/value"),
                    publicKeys
                            .get(1)
                            .at("/cryptoProperties/relatedCryptoMaterialProperties/value"));
            assertEquals(
                    Base64.getEncoder().encodeToString(ed.getPublic().getEncoded()),
                    publicKeys
                            .get(0)
                            .at("/cryptoProperties/relatedCryptoMaterialProperties/value")
                            .asText());
            assertEquals(
                    "Ed25519", algorithmOf(components, publicKeys.get(0)).path("name").asText());
            assertEquals(
                    Set.of("etc/jwks.json:" + lineOf(set, "\"keys\"", 0), "srv/ed25519.jwk:1"),
                    Set.of(occurrence(publicKeys.get(0)), occurrence(publicKeys.get(1))));

            JsonNode secretKey = keys.get("secret-key").getFirst();
            JsonNode material = secretKey.at("/cryptoProperties/relatedCryptoMaterialProperties");
            assertEquals(256, material.path("size").asInt());
            assertFalse(material.has("value"));
            assertEquals(
                    "etc/jwks.json:" + lineOf(set, "\"kty\" : \"oct\"", -1), occurrence(secretKey));
            assertEquals("HMAC-SHA-256", algorithmOf(components, secretKey).path("name").asText());

            JsonNode privateKey = keys.get("private-key").getFirst();
            material = privateKey.at("/cryptoProperties/relatedCryptoMaterialProperties");
            assertEquals("JWK", material.path("format").asText());
            assertFalse(material.has("value"));
            assertEquals("srv/app.json:1", occurrence(privateKey));
            JsonNode ecdh = algorithmOf(components, privateKey);
            assertEquals("ECDH-secp384r1", ecdh.path("name").asText());
            assertEquals(
                    "key-agree",
                    ecdh.at("/cryptoProperties/algorithmProperties/primitive").asText());
        }
    }

    @ParameterizedTest
    @CsvSource({
        "VERSION_16, 128", "VERSION_16, 192", "VERSION_16, 256",
        "VERSION_17, 128", "VERSION_17, 192", "VERSION_17, 256",
    })
    void gcmEncryptionAndWrappingKeepSeparateReferences(Version version, int bits)
            throws Exception {
        // Identify each secret by its source file, since its value must never reach the report.
        String gcm = "A" + bits + "GCM";
        String wrapping = gcm + "KW";
        var operations = List.of("wrapKey", "unwrapKey");
        var hints = new LinkedHashMap<String, Map<String, Object>>();
        hints.put(gcm + ".jwk", Map.of("alg", gcm));
        hints.put(wrapping + ".jwk", Map.of("alg", wrapping, "use", "enc", "key_ops", operations));
        hints.put("empty-operations.jwk", Map.of("alg", wrapping, "key_ops", List.of()));
        hints.put("dir.jwk", Map.of("alg", "dir"));

        // Give each declaration a fresh key so we can check redaction across both scans.
        var files = new LinkedHashMap<String, byte[]>();
        var secrets = new ArrayList<String>();
        var random = new SecureRandom();
        for (var file : hints.entrySet()) {
            byte[] value = new byte[bits / Byte.SIZE];
            random.nextBytes(value);
            var jwk = JsonWebKeys.secret(value);
            jwk.putAll(file.getValue());
            secrets.add((String) jwk.get("k"));
            files.put(file.getKey(), JSON.writeValueAsBytes(jwk));
        }

        // Check the same files in both scan modes, including their diagnostics.
        var log = new StringWriter();
        var report =
                CliLogger.LOG.withWriter(
                        new PrintWriter(log), () -> directoryAndImage(temp, version, files));
        String output = report.toString() + log;
        assertFalse(output.contains("credential@"));
        for (String secret : secrets) {
            assertFalse(output.contains(secret));
        }

        // Every key retains its original length, format and location.
        var keys =
                materials(report, "secret-key").stream()
                        .collect(Collectors.toMap(ScanReports::location, key -> key));
        assertEquals(files.keySet(), keys.keySet());
        for (var key : keys.values()) {
            var material = key.at(MATERIAL);
            assertEquals("JWK", material.path("format").asText());
            assertEquals(bits, material.path("size").asInt());
            assertFalse(material.has("value"));
            assertEquals(1, key.at("/evidence/occurrences/0/line").asInt());
        }

        // Neither direct use nor an empty list of operations identifies a usable algorithm.
        for (String file : List.of("dir.jwk", "empty-operations.jwk")) {
            var key = keys.get(file);
            assertFalse(key.at(MATERIAL).has("algorithmRef"), file);
            assertTrue(links(key).isEmpty(), file);
            assertTrue(dependsOn(report, key).isEmpty(), file);
        }

        // Both algorithms have the same name. Follow each key's links to its own primitive.
        var components = byReference(report);
        String wrapPrimitive = version == Version.VERSION_17 ? "key-wrap" : "other";
        var primitives = Map.of(gcm + ".jwk", "block-cipher", wrapping + ".jwk", wrapPrimitive);
        assertNotEquals(
                keys.get(gcm + ".jwk").at(MATERIAL + "/algorithmRef"),
                keys.get(wrapping + ".jwk").at(MATERIAL + "/algorithmRef"));
        for (var entry : primitives.entrySet()) {
            var key = keys.get(entry.getKey());
            var algorithm = algorithmOf(components, key);
            assertNotNull(algorithm, entry.getKey());
            assertEquals("AES-" + bits + "-GCM", algorithm.path("name").asText());
            assertEquals(
                    entry.getValue(),
                    algorithm.at("/cryptoProperties/algorithmProperties/primitive").asText());
            assertEquals(location(key), location(algorithm));
            assertEquals(List.of(ref(algorithm)), dependsOn(report, key));
            if (version == Version.VERSION_17) {
                assertEquals(Map.of("algorithm", ref(algorithm)), links(key));
            }
        }
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void rsaOaepKeysKeepTheirOwnDigestAndMaskInOneSet(Version version) throws Exception {
        // Match the reported public keys to their declared variants independently of scan order.
        var variants =
                Map.of(
                        "RSA-OAEP", "SHA-1",
                        "RSA-OAEP-256", "SHA-256",
                        "RSA-OAEP-384", "SHA-384",
                        "RSA-OAEP-512", "SHA-512");
        var jwks = new ArrayList<Map<String, Object>>();
        var digestByKey = new LinkedHashMap<String, String>();
        for (var variant : variants.entrySet()) {
            var pair = JsonWebKeys.pair("RSA");
            var jwk = JsonWebKeys.jwk(pair, false);
            jwk.put("alg", variant.getKey());
            jwks.add(jwk);
            String value = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
            digestByKey.put(value, variant.getValue());
        }

        // Scan all four variants together so merging their dependencies would be visible.
        byte[] set = JSON.writeValueAsBytes(Map.of("keys", jwks));
        var report = directoryAndImage(temp, version, Map.of("jwks.json", set));
        var components = byReference(report);
        var publicKeys = materials(report, "public-key");
        assertEquals(variants.size(), publicKeys.size());
        for (var key : publicKeys) {
            // The key's algorithmRef and dependency must identify the same OAEP variant.
            String digest = digestByKey.remove(key.at(MATERIAL + "/value").asText());
            assertNotNull(digest);
            var oaep = algorithmOf(components, key);
            assertEquals("RSA-OAEP-" + digest + "-MGF1-2048", oaep.path("name").asText());
            assertEquals(List.of(ref(oaep)), dependsOn(report, key));

            // Each MGF1 component must point back to just this variant's digest.
            var parameters =
                    dependsOn(report, oaep).stream()
                            .map(components::get)
                            .collect(Collectors.toMap(c -> c.required("name").asText(), c -> c));
            assertEquals(Set.of(digest, "MGF1"), parameters.keySet());
            assertEquals(
                    List.of(ref(parameters.get(digest))),
                    dependsOn(report, parameters.get("MGF1")));
        }
    }

    @Test
    void mixedP256AndMlDsaKeysMatchInDirectoryAndImageWithoutTheSeed() throws Exception {
        KeyPair mlDsa = JsonWebKeys.pair("ML-DSA-65");
        var privateJwk = JsonWebKeys.jwk(mlDsa, true);
        var set =
                List.of(
                        JsonWebKeys.jwk(JsonWebKeys.pair("secp256r1"), false),
                        JsonWebKeys.jwk(mlDsa, false),
                        privateJwk);
        var files = Map.of("jwks.json", JSON.writeValueAsBytes(Map.of("keys", set)));
        var report = directoryAndImage(temp, Version.VERSION_17, files);
        assertFalse(report.toString().contains((String) privateJwk.get("priv")));

        var components = byReference(report);
        var keys = keys(components);
        assertEquals(Set.of("public-key", "private-key"), keys.keySet());
        assertEquals(
                List.of("EC-secp256r1", "ML-DSA-65"),
                keys.get("public-key").stream()
                        .map(key -> algorithmOf(components, key).path("name").asText())
                        .sorted()
                        .toList());
        var privateKey = only(keys.get("private-key"));
        assertEquals("ML-DSA-65", algorithmOf(components, privateKey).path("name").asText());
        assertEquals("JWK", privateKey.at(MATERIAL + "/format").asText());
        assertFalse(privateKey.at(MATERIAL).has("value"));
    }

    @Test
    void x5cCertificatesUseTheCertificatePathAndOnlyAMatchingLeafIsLinked() throws Exception {
        KeyPair ca = JsonWebKeys.pair("secp384r1");
        KeyPair leaf = JsonWebKeys.pair("RSA");
        KeyPair other = JsonWebKeys.pair("RSA");
        X509CertificateHolder root = JsonWebKeys.certificate(ca, "jwk ca", ca, "jwk ca");
        X509CertificateHolder issued = JsonWebKeys.certificate(leaf, "jwk leaf", ca, "jwk ca");
        X509CertificateHolder unrelated =
                JsonWebKeys.certificate(other, "other leaf", ca, "jwk ca");

        var matching = JsonWebKeys.jwk(leaf, false);
        matching.put("alg", "RS256");
        matching.put("x5c", List.of(JsonWebKeys.x5c(issued), JsonWebKeys.x5c(root)));
        matching.put("x5t#S256", JsonWebKeys.base64url(sha256(issued.getEncoded())));
        matching.put("x5u", "https://example.invalid/never-fetched.pem");
        // The leaf of the second key certifies a different key, so the JWK is not linked to it.
        var mismatched = JsonWebKeys.jwk(leaf, true);
        mismatched.put(
                "x5c", List.of("not base64!", JsonWebKeys.x5c(unrelated), JsonWebKeys.x5c(root)));
        var mismatchedLeaf = JsonWebKeys.jwk(other, false);
        mismatchedLeaf.put("x5c", List.of(JsonWebKeys.x5c(issued)));
        String text =
                JSON.writerWithDefaultPrettyPrinter()
                        .writeValueAsString(
                                Map.of("keys", List.of(matching, mismatched, mismatchedLeaf)));

        var files = Map.of("jwks.json", text.getBytes(StandardCharsets.UTF_8));
        Path root2 = Files.createDirectory(temp.resolve("x5c"));
        Files.write(root2.resolve("jwks.json"), files.get("jwks.json"));
        Path layout = temp.resolve("x5c-layout");
        OciImages.write(layout, files);
        JsonNode directory = directory(root2);
        JsonNode image = scan(new ImageScanner(), layout, Version.VERSION_17);
        assertEquals(graph(directory), graph(image));

        var components = byReference(directory);
        JsonNode rootNode = certificate(components, root);
        JsonNode leafNode = certificate(components, issued);
        JsonNode otherNode = certificate(components, unrelated);
        // Each x5c entry is a certificate occurrence at its own string, without trust.
        assertEquals(2, rootNode.at("/evidence/occurrences").size());
        assertEquals(2, leafNode.at("/evidence/occurrences").size());
        assertEquals(1, otherNode.at("/evidence/occurrences").size());
        for (JsonNode node : List.of(rootNode, leafNode, otherNode)) {
            for (JsonNode hit : node.at("/evidence/occurrences")) {
                assertEquals("JWK x5c", hit.path("additionalContext").asText());
            }
            assertFalse(
                    node.path("properties")
                            .findValuesAsText("name")
                            .contains("cbomkit:trustAnchor"));
        }
        assertEquals("true", property(rootNode, "cbomkit:selfSigned"));
        assertTrue(leafNode.path("properties").isEmpty());
        assertTrue(otherNode.path("properties").isEmpty());

        // Issuer links and signature parameters are resolved as for any certificate.
        assertTrue(dependsOn(directory, leafNode).contains(rootNode.get("bom-ref").asText()));
        assertTrue(dependsOn(directory, otherNode).contains(rootNode.get("bom-ref").asText()));
        var signature =
                components.get(
                        leafNode.at("/cryptoProperties/certificateProperties/signatureAlgorithmRef")
                                .asText());
        assertEquals("ECDSA-secp384r1-SHA-256", signature.path("name").asText());

        // Only the first JWK names its certificate. The thumbprint stays off the key.
        var jwkKeys = new ArrayList<JsonNode>();
        for (JsonNode component : components.values()) {
            JsonNode hit = component.at("/evidence/occurrences/0");
            if (component.at("/cryptoProperties/relatedCryptoMaterialProperties").isObject()
                    && !hit.has("additionalContext")) {
                jwkKeys.add(component);
            }
        }
        assertEquals(3, jwkKeys.size(), jwkKeys::toString);
        String leafRef = leafNode.get("bom-ref").asText();
        String x5t = (String) matching.get("x5t#S256");
        assertFalse(directory.toString().contains(x5t));
        assertFalse(directory.toString().contains("example.invalid"));
        int linked = 0;
        for (JsonNode key : jwkKeys) {
            var certificates =
                    dependsOn(directory, key).stream()
                            .filter(ref ->
                                    components
                                            .get(ref)
                                            .at("/cryptoProperties/assetType")
                                            .asText()
                                            .equals("certificate"))
                            .toList();
            if (certificates.isEmpty()) {
                continue;
            }
            linked++;
            assertEquals(List.of(leafRef), certificates);
            assertEquals(
                    "public-key",
                    key.at("/cryptoProperties/relatedCryptoMaterialProperties/type").asText());
            assertEquals(
                    "RSA-PKCS1-1.5-SHA-256-2048",
                    algorithmOf(components, key).path("name").asText());
        }
        assertEquals(1, linked);
    }

    @Test
    void repeatedKeysKeepOneOccurrencePerSourceKeyInDirectoryAndImage() throws Exception {
        KeyPair pair = JsonWebKeys.pair("secp256r1");
        var key = JsonWebKeys.jwk(pair, false);
        key.put("use", "sig");
        String line = JSON.writeValueAsString(key);
        // The same key twice in one set, once more on its own line and in a second file.
        String text =
                JSON.writeValueAsString(Map.of("keys", List.of(key, key))) + "\n" + line + "\n";
        var files =
                Map.of(
                        "a/keys.jsonl", text.getBytes(StandardCharsets.UTF_8),
                        "b/key.json", line.getBytes(StandardCharsets.UTF_8));
        Path root = Files.createDirectory(temp.resolve("repeated"));
        for (var file : files.entrySet()) {
            Files.createDirectories(root.resolve(file.getKey()).getParent());
            Files.write(root.resolve(file.getKey()), file.getValue());
        }
        Path layout = temp.resolve("repeated-layout");
        OciImages.write(layout, files);
        JsonNode directory = directory(root);
        JsonNode image = scan(new ImageScanner(), layout, Version.VERSION_17);
        assertEquals(graph(directory), graph(image));

        var keys = keys(byReference(image)).get("public-key");
        assertEquals(4, keys.size());
        var occurrences = new ArrayList<String>();
        for (JsonNode found : keys) {
            assertEquals(1, found.at("/evidence/occurrences").size());
            JsonNode hit = found.at("/evidence/occurrences/0");
            occurrences.add(occurrence(found) + ":" + hit.path("offset").asInt());
            assertEquals(
                    Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()),
                    found.at("/cryptoProperties/relatedCryptoMaterialProperties/value").asText());
        }
        String first = text.lines().findFirst().orElseThrow();
        assertEquals(
                Set.of(
                        "a/keys.jsonl:1:" + first.indexOf("{\"kty\""),
                        "a/keys.jsonl:1:" + first.lastIndexOf("{\"kty\""),
                        "a/keys.jsonl:2:0",
                        "b/key.json:1:0"),
                Set.copyOf(occurrences));
        // All four occurrences share the one ECDSA algorithm.
        var algorithms =
                keys.stream()
                        .map(found ->
                                found.at(
                                                "/cryptoProperties/relatedCryptoMaterialProperties/algorithmRef")
                                        .asText())
                        .distinct()
                        .toList();
        assertEquals(1, algorithms.size());
        assertEquals(
                "ECDSA-secp256r1",
                byReference(image).get(algorithms.getFirst()).path("name").asText());
    }

    @ParameterizedTest
    @CsvSource({"VERSION_16, a-leaf.pem", "VERSION_17, a-leaf.pem", "VERSION_17, z-leaf.pem"})
    void aLeafAlsoFoundAsPemLinksEveryJwkToTheMergedCertificate(Version version, String pem)
            throws Exception {
        KeyPair leaf = JsonWebKeys.pair("secp256r1");
        X509CertificateHolder certificate = JsonWebKeys.certificate(leaf, "leaf", leaf, "leaf");
        var jwk = JsonWebKeys.jwk(leaf, false);
        jwk.put("x5c", List.of(JsonWebKeys.x5c(certificate)));
        Path root = Files.createDirectory(temp.resolve("merged"));
        Files.writeString(
                root.resolve(pem), Pkcs7Bundles.pem("CERTIFICATE", certificate.getEncoded()));
        Files.writeString(
                root.resolve("b-jwks.json"), JSON.writeValueAsString(Map.of("keys", List.of(jwk))));
        Files.writeString(root.resolve("c-key.json"), JSON.writeValueAsString(jwk));

        JsonNode report = directory(root, version);
        var components = byReference(report);
        JsonNode node = certificate(components, certificate);
        assertEquals(3, node.at("/evidence/occurrences").size());

        // The walk order decides which occurrence comes first, so find each JWK by its file.
        // The certificate's own subject key also has occurrences in these files, at x5c.
        String certificateRef = node.get("bom-ref").asText();
        String subjectKey =
                node.at("/cryptoProperties/certificateProperties/subjectPublicKeyRef").asText();
        var jwkKeys = new ArrayList<JsonNode>();
        for (JsonNode component : components.values()) {
            String type =
                    component.at("/cryptoProperties/relatedCryptoMaterialProperties/type").asText();
            if (type.equals("public-key")
                    && !component.get("bom-ref").asText().equals(subjectKey)) {
                jwkKeys.add(component);
            }
        }
        assertEquals(
                Set.of("b-jwks.json", "c-key.json"),
                Set.copyOf(jwkKeys.stream().map(ScanReports::location).toList()));
        for (JsonNode key : jwkKeys) {
            assertTrue(dependsOn(report, key).contains(certificateRef), key::toString);
        }
    }

    @Test
    void kubernetesSecretsAndInlineJsonBesideAJwkAreReportedOnce() throws Exception {
        var jwk = JsonWebKeys.jwk(JsonWebKeys.pair("secp256r1"), true);
        jwk.put("alg", "ES256");
        String set = JSON.writeValueAsString(Map.of("keys", List.of(jwk)));
        String yaml =
                "kind: Secret\ndata:\n  jwks.json: "
                        + Base64.getEncoder().encodeToString(set.getBytes(StandardCharsets.UTF_8))
                        + "\nstringData:\n  inline.json: |\n    "
                        + set
                        + "\n";
        Path root = Files.createDirectory(temp.resolve("k8s"));
        Files.writeString(root.resolve("secret.yaml"), yaml);
        var components = byReference(directory(root));
        var keys = keys(components).get("private-key");
        assertEquals(2, keys.size(), components.values()::toString);
        assertEquals(
                Set.of("secret.yaml:3", "secret.yaml:6"),
                Set.of(occurrence(keys.get(0)), occurrence(keys.get(1))));
        for (JsonNode key : keys) {
            assertEquals(
                    "ECDSA-secp256r1-SHA-256", algorithmOf(components, key).path("name").asText());
        }
        assertFalse(components.values().toString().contains("credential@"));
    }

    private static Map<String, List<JsonNode>> keys(Map<String, JsonNode> components) {
        var keys = new LinkedHashMap<String, List<JsonNode>>();
        for (JsonNode component : components.values()) {
            String type =
                    component.at("/cryptoProperties/relatedCryptoMaterialProperties/type").asText();
            if (!type.isEmpty()
                    && !component.at("/evidence/occurrences/0").has("additionalContext")) {
                keys.computeIfAbsent(type, ignored -> new ArrayList<>()).add(component);
            }
        }
        return keys;
    }

    private static JsonNode algorithmOf(Map<String, JsonNode> components, JsonNode key) {
        var ref = key.at("/cryptoProperties/relatedCryptoMaterialProperties/algorithmRef").asText();
        return components.get(ref);
    }

    private static String occurrence(JsonNode component) {
        JsonNode hit = component.at("/evidence/occurrences/0");
        return hit.path("location").asText() + ":" + hit.path("line").asText();
    }

    private static int lineOf(String text, String marker, int delta) {
        var lines = text.lines().toList();
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).contains(marker)) {
                return i + 1 + delta;
            }
        }
        throw new AssertionError(marker);
    }

    private static JsonNode certificate(
            Map<String, JsonNode> components, X509CertificateHolder holder) throws Exception {
        String name = "certificate@id:" + HexFormat.of().formatHex(sha256(holder.getEncoded()));
        return components.values().stream()
                .filter(c -> c.path("name").asText().equals(name))
                .findFirst()
                .orElseThrow();
    }

    private static byte[] sha256(byte[] bytes) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }
}
