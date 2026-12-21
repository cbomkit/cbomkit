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
import java.io.PrintWriter;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.sec.ECPrivateKey;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.image.ImageScanner;

class KeyEncodingTest {
    @Test
    void traditionalDerKeysMatchPemInDirectoryAndImage(@TempDir Path temp) throws Exception {
        // Extract the traditional RSA encodings from the standard key wrappers.
        var rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        var pair = rsa.generateKeyPair();
        byte[] pkcs8 = pair.getPrivate().getEncoded();
        byte[] spki = pair.getPublic().getEncoded();
        byte[] privateRsa = PrivateKeyInfo.getInstance(pkcs8).getPrivateKey().getOctets();
        byte[] publicRsa = SubjectPublicKeyInfo.getInstance(spki).getPublicKeyData().getOctets();

        // Generate a matching EC public point and private scalar.
        var ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec("secp256r1"));
        var ecPair = ec.generateKeyPair();
        var point = SubjectPublicKeyInfo.getInstance(ecPair.getPublic().getEncoded());

        // Standalone SEC1 includes the curve parameters that PKCS#8 carries in its header.
        byte[] sec1 =
                new ECPrivateKey(
                                256,
                                ((java.security.interfaces.ECPrivateKey) ecPair.getPrivate())
                                        .getS(),
                                point.getPublicKeyData(),
                                point.getAlgorithm().getParameters())
                        .getEncoded();

        // Include both binary and armored forms of the same keys.
        var files =
                Map.of(
                        "rsa.der", privateRsa,
                        "rsa.pem", pem("RSA PRIVATE KEY", privateRsa),
                        "rsa-pkcs8.der", pkcs8,
                        "public.der", publicRsa,
                        "public.pem", pem("RSA PUBLIC KEY", publicRsa),
                        "public-spki.der", spki,
                        "ec.der", sec1,
                        "ec.pem", pem("EC PRIVATE KEY", sec1),
                        "ec-pkcs8.der", ecPair.getPrivate().getEncoded(),
                        "copy", privateRsa);

        // Mix invalid encodings into the scan to check that they remain unclaimed.
        var inputs = new HashMap<>(files);
        inputs.put("truncated.der", Arrays.copyOf(privateRsa, privateRsa.length - 1));

        // The SEC1 sequence fits in a short length. A long-form length is BER, but invalid DER.
        byte[] nonMinimal = new byte[sec1.length + 1];
        nonMinimal[0] = 0x30;
        nonMinimal[1] = (byte) 0x81;
        System.arraycopy(sec1, 1, nonMinimal, 2, sec1.length - 1);
        inputs.put("nonminimal.der", nonMinimal);

        // Populate a directory and an image with identical input bytes.
        Path root = Files.createDirectory(temp.resolve("keys"));
        for (var entry : inputs.entrySet()) {
            Files.write(root.resolve(entry.getKey()), entry.getValue());
        }
        Path layout = temp.resolve("image");
        OciImages.write(layout, inputs);

        // Capture diagnostics from both scans for the disclosure checks.
        var log = new StringWriter();
        var writer = new PrintWriter(log);
        var directory = CliLogger.LOG.withWriter(writer, () -> directory(root));
        var image =
                CliLogger.LOG.withWriter(
                        writer, () -> scan(new ImageScanner(), layout, Version.VERSION_17));

        // Interior PEM lines also occur in the unwrapped base64 of the corresponding DER.
        String output = directory.toString() + image + log;
        assertFalse(
                output.contains(
                        Pkcs7Bundles.pem("RSA PRIVATE KEY", privateRsa).lines().toList().get(10)));
        assertFalse(
                output.contains(Pkcs7Bundles.pem("EC PRIVATE KEY", sec1).lines().toList().get(1)));

        assertTraditionalKeys(directory, files.keySet(), spki);
        assertEquals(graph(directory), graph(image));
    }

    private static void assertTraditionalKeys(JsonNode report, Set<String> files, byte[] spki) {
        // Collect each key once and check how its encoding affects the evidence.
        var components = byReference(report);
        var keys = new HashSet<String>();
        for (var component : components.values()) {
            var material = component.at("/cryptoProperties/relatedCryptoMaterialProperties");
            if (!material.isObject()) {
                continue;
            }
            String file = location(component);
            assertTrue(keys.add(file), file);
            assertEquals(1, component.at("/evidence/occurrences").size(), file);

            var hit = component.at("/evidence/occurrences/0");
            if (file.endsWith(".pem")) {
                assertEquals(1, hit.path("line").asInt(), file);
            } else {
                assertEquals(1, hit.size(), file); // Binary evidence carries only the path.
            }
            String ref = material.path("algorithmRef").asText();

            assertEquals(List.of(ref), dependsOn(report, component), file);
            var algorithm = components.get(ref);
            if (file.startsWith("ec")) {
                assertEquals("EC-secp256r1", algorithm.path("name").asText(), file);
                assertEquals(
                        "secp256r1",
                        algorithm.at("/cryptoProperties/algorithmProperties/curve").asText(),
                        file);
            } else {
                assertEquals("RSA-2048", algorithm.path("name").asText(), file);
                assertEquals(2048, material.path("size").asInt(), file);
            }

            // Only public material may include the encoded value.
            if (file.startsWith("public")) {
                assertEquals("public-key", material.path("type").asText(), file);
                assertEquals("DER", material.path("format").asText(), file);
                assertArrayEquals(
                        spki, Base64.getDecoder().decode(material.path("value").asText()), file);
            } else {
                assertEquals("private-key", material.path("type").asText(), file);
                assertEquals(
                        file.endsWith(".pem") ? "PEM" : "DER",
                        material.path("format").asText(),
                        file);
                assertFalse(material.has("value"), file);
            }
        }

        assertEquals(files, keys);
        assertEquals(files.size() + 2, components.size());
    }

    private static byte[] pem(String label, byte[] der) {
        return Pkcs7Bundles.pem(label, der).getBytes(StandardCharsets.US_ASCII);
    }

    @Test
    void mixedKubernetesListsKeepEachOccurrenceAndRedactPrivateKeys(@TempDir Path temp)
            throws Exception {
        // Reuse the same certificate and key across all list representations.
        Path root = Files.createDirectory(temp.resolve("manifests"));
        String certPem =
                Pkcs7Bundles.pem("CERTIFICATE", Pkcs7Bundles.certificate("tls").getEncoded());
        var privateKey = KeyPairGenerator.getInstance("EC").generateKeyPair().getPrivate();
        String keyPem = Pkcs7Bundles.pem("PRIVATE KEY", privateKey.getEncoded());
        String cert =
                Base64.getEncoder().encodeToString(certPem.getBytes(StandardCharsets.US_ASCII));
        String key = Base64.getEncoder().encodeToString(keyPem.getBytes(StandardCharsets.US_ASCII));

        // Embed the material in both Secret and ConfigMap entries.
        Files.writeString(
                root.resolve("list.yaml"),
                """
                apiVersion: v1
                items:
                - apiVersion: v1
                  kind: Secret
                  data:
                    tls.crt: %1$s
                    tls.key: %2$s
                - apiVersion: v1
                  kind: ConfigMap
                  binaryData:
                    ca.crt: %1$s
                kind: List
                """
                        .formatted(cert, key));

        Files.writeString(
                root.resolve("list.json"),
                """
                {"apiVersion": "v1", "kind": "List", "items": [
                  {"apiVersion": "v1", "kind": "Secret", "data": {
                    "tls.crt": "%1$s",
                    "tls.key": "%2$s"
                  }},
                  {"apiVersion": "v1", "kind": "ConfigMap", "binaryData": {
                    "ca.crt": "%1$s"
                  }}
                ]}
                """
                        .formatted(cert, key));

        // A malformed list must never expose its undecoded key in diagnostics.
        Files.writeString(
                root.resolve("malformed.json"),
                """
                {"apiVersion": "v1", "kind": "List", "items": [
                  {"apiVersion": "v1", "kind": "Secret", "data": ["%s"]}
                ]}
                """
                        .formatted(key));

        // Check the report and both command streams for private material.
        Path output = temp.resolve("report.json");
        var result = CommandResult.run(0, "scan", "dir", root.toString(), "-o", output.toString());
        String json = Files.readString(output);
        for (String sensitive : List.of(key, keyPem.lines().skip(1).findFirst().orElseThrow())) {
            assertFalse(json.contains(sensitive));
            assertFalse(result.out().contains(sensitive));
            assertFalse(result.err().contains(sensitive));
        }
        assertFalse(json.contains("credential@"));

        // Collect the original locations of the merged certificate and key occurrences.
        var report = JSON.readTree(json);
        assertEquals(1, report.findValues("certificateProperties").size());
        var certificates = new ArrayList<String>();
        var keys = new ArrayList<String>();
        for (var component : report.path("components")) {
            var crypto = component.path("cryptoProperties");
            var material = crypto.path("relatedCryptoMaterialProperties");
            List<String> occurrences;
            if (crypto.has("certificateProperties")) {
                occurrences = certificates;
            } else if ("private-key".equals(material.path("type").asText())) {
                assertFalse(material.has("value"));
                occurrences = keys;
            } else {
                continue;
            }
            for (var hit : component.at("/evidence/occurrences")) {
                occurrences.add(
                        hit.path("location").asText()
                                + ":"
                                + hit.path("line").asText()
                                + ":"
                                + hit.path("offset").asText());
            }
        }

        assertEquals(
                List.of("list.json:3:15", "list.json:7:14", "list.yaml:11:12", "list.yaml:6:13"),
                certificates.stream().sorted().toList());
        assertEquals(List.of("list.json:4:15", "list.yaml:7:13"), keys.stream().sorted().toList());
    }

    @Test
    void derAndPemShareTheKeyValueButKeepTheirOwnEvidence(@TempDir Path root) throws Exception {
        // Write the same public key in binary and armored form.
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        byte[] key = generator.generateKeyPair().getPublic().getEncoded();
        Files.write(root.resolve("public.der"), key);
        Files.writeString(
                root.resolve("public.pem"),
                "example\r\n\r\n" + Pkcs7Bundles.pem("PUBLIC KEY", key).replace("\n", "\r\n"));

        // Compare the stored key bytes independently of each file's source location.
        var components = byReference(directory(root));
        assertEquals(3, components.size());
        var occurrences = new HashMap<String, JsonNode>();
        for (var component : components.values()) {
            var material = component.at("/cryptoProperties/relatedCryptoMaterialProperties");
            if ("public-key".equals(material.path("type").asText())) {
                assertEquals("DER", material.get("format").asText());
                assertEquals(
                        Base64.getEncoder().encodeToString(key), material.get("value").asText());
                occurrences.put(location(component), component.at("/evidence/occurrences/0"));
                var algorithm = components.get(material.get("algorithmRef").asText());
                assertEquals(
                        "secp256r1",
                        algorithm.at("/cryptoProperties/algorithmProperties/curve").asText());
                assertEquals(
                        "nist/P-256",
                        algorithm
                                .at("/cryptoProperties/algorithmProperties/ellipticCurve")
                                .asText());
            }
        }

        assertEquals(JSON.readTree("{\"location\":\"public.der\"}"), occurrences.get("public.der"));
        assertEquals(
                JSON.readTree("{\"location\":\"public.pem\",\"line\":3,\"offset\":0}"),
                occurrences.get("public.pem"));
    }

    @Test
    void explicitAndNamedP256KeysShareOneAlgorithm(@TempDir Path root) throws Exception {
        // Start with a public key identified by its named curve.
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        var pair = generator.generateKeyPair();
        var named = SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded());
        Files.write(root.resolve("named.pub"), named.getEncoded());

        // Encode the same key with the full parameters, as OpenSSL's -param_enc explicit does.
        var p256 = ECNamedCurveTable.getByName("secp256r1");
        var explicit =
                new SubjectPublicKeyInfo(
                        new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, p256),
                        named.getPublicKeyData());
        Files.write(root.resolve("explicit.pub"), explicit.getEncoded());

        var privateKey =
                new ECPrivateKey(
                        p256.getN().bitLength(),
                        ((java.security.interfaces.ECPrivateKey) pair.getPrivate()).getS(),
                        named.getPublicKeyData(),
                        p256);
        Files.writeString(
                root.resolve("explicit.key"),
                Pkcs7Bundles.pem("EC PRIVATE KEY", privateKey.getEncoded()));
        Files.write(root.resolve("explicit.der"), privateKey.getEncoded());

        var name = new X500Name("CN=explicit");
        var now = new Date();
        var certificate =
                new X509v3CertificateBuilder(
                                name,
                                BigInteger.ONE,
                                now,
                                new Date(now.getTime() + 86_400_000L),
                                name,
                                explicit)
                        .build(
                                new JcaContentSignerBuilder("SHA256withECDSA")
                                        .build(pair.getPrivate()));
        Files.write(root.resolve("explicit.crt"), certificate.getEncoded());

        // Collect the algorithm references from every representation of the key.
        var report = directory(root);
        var components = byReference(report);
        var keys = new HashMap<String, String>();
        for (var component : components.values()) {
            var material = component.at("/cryptoProperties/relatedCryptoMaterialProperties");
            if (material.has("algorithmRef")) {
                keys.put(
                        material.get("type").asText() + " " + location(component),
                        material.get("algorithmRef").asText());
            }
        }

        // The named key provides the expected reference for the explicit encodings.
        String ref = keys.get("public-key named.pub");
        assertNotNull(ref);
        assertEquals(ref, keys.get("public-key explicit.pub"));
        assertEquals(ref, keys.get("private-key explicit.key"));
        assertEquals(ref, keys.get("private-key explicit.der"));
        assertEquals(ref, keys.get("public-key explicit.crt"));
        assertEquals("EC-secp256r1", components.get(ref).get("name").asText());

        var signature = components.get(report.findValue("signatureAlgorithmRef").asText());
        assertEquals("ECDSA-secp256r1-SHA-256", signature.get("name").asText());
    }

    @Test
    void copiesOfOneCertificateShareItsSubjectKeyAndOccurrences(@TempDir Path root)
            throws Exception {
        // Repeat the same certificate in a bundle and as standalone files.
        String pem = Files.readString(Path.of("src/test/resources/fixtures/ec-certificate.pem"));
        Files.writeString(root.resolve("ca.pem"), pem);
        Files.writeString(root.resolve("bundle.pem"), "# bundle\n" + pem + pem);
        Files.write(
                root.resolve("ca.der"),
                Base64.getMimeDecoder().decode(pem.replaceAll("-----[A-Z ]+-----", "")));

        // Check that all copies resolve to one certificate and one subject key.
        var report = directory(root);
        var components = byReference(report);
        assertEquals(1, report.findValues("certificateProperties").size());
        assertEquals(1, report.findValues("relatedCryptoMaterialProperties").size());
        var certificate =
                components.values().stream()
                        .filter(c -> c.at("/cryptoProperties/certificateProperties").isObject())
                        .findFirst()
                        .orElseThrow();
        assertTrue(certificate.get("name").asText().matches("certificate@id:[0-9a-f]{64}"));
        var properties = certificate.at("/cryptoProperties/certificateProperties");
        assertFalse(properties.has("certificateFormat"));
        var key = components.get(properties.get("subjectPublicKeyRef").asText());
        assertEquals(
                "public-key",
                key.at("/cryptoProperties/relatedCryptoMaterialProperties/type").asText());

        // Both components must retain the original set of evidence locations.
        for (var component : List.of(certificate, key)) {
            var hits =
                    component
                            .at("/evidence/occurrences")
                            .valueStream()
                            .map(o -> o.path("location").asText() + ":" + o.path("line").asText())
                            .sorted()
                            .toList();
            assertEquals(List.of("bundle.pem:16", "bundle.pem:2", "ca.der:", "ca.pem:1"), hits);
        }
    }
}
