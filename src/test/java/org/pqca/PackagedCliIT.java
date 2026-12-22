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
import static org.pqca.PackagedCli.*;
import static org.pqca.ScanReports.*;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.cyclonedx.Version;
import org.eclipse.jgit.api.Git;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.pqca.fixture.Pkcs7Bundles;

class PackagedCliIT {
    @TempDir Path temp;

    @ParameterizedTest
    @CsvSource({"NetLock_Arany_=Class_Gold=_Főtanúsítvány.crt, notes.txt", "server.crt, é.txt"})
    void nonAsciiFileNamesPreserveFindingsAcrossLocales(String certificate, String text)
            throws Exception {
        // Use the same non-ASCII paths in the directory and the image.
        var der = Pkcs7Bundles.certificate("server").getEncoded();
        var files =
                Map.of(
                        certificate,
                                Pkcs7Bundles.pem("CERTIFICATE", der)
                                        .getBytes(StandardCharsets.US_ASCII),
                        text, "text\n".getBytes(StandardCharsets.UTF_8));

        Path root = Files.createDirectory(temp.resolve("dir"));
        for (var file : files.entrySet()) {
            Files.write(root.resolve(file.getKey()), file.getValue());
        }
        OciImages.write(temp.resolve("image"), files);

        // Compare each locale with a baseline from the same scanner.
        List<Map<String, String>> locales =
                List.of(Map.of("LC_ALL", "C"), Map.of(), Map.of("LANG", "cbomkit_MISSING.UTF-8"));
        for (String scanner : List.of("dir", "image")) {
            var baseline = scanWithLocale(scanner, Map.of("LC_ALL", "C.UTF-8"));
            assertEquals(List.of("CN=server"), baseline.findValuesAsText("subjectName"));
            assertEquals(List.of(certificate), locations(baseline));

            var expected = graph(baseline);
            for (var env : locales) {
                assertEquals(
                        expected, graph(scanWithLocale(scanner, env)), scanner + " with " + env);
            }
        }
    }

    private JsonNode scanWithLocale(String scanner, Map<String, String> env) throws Exception {
        // Remove the previous output so a stale report cannot satisfy the next check.
        Path output = temp.resolve(scanner + ".json");
        Files.deleteIfExists(output);
        run(temp, env, "scan", scanner, temp.resolve(scanner).toString(), "-o", output.toString());

        return readReport(output, Version.VERSION_17);
    }

    @Test
    void aNewBranchReportsOnlyItsNameInGitHubActions() throws Exception {
        // The local checkout has a branch but no commit or remote yet.
        Path root = temp.resolve("checkout");
        try (Git ignored = Git.init().setDirectory(root.toFile()).setInitialBranch("main").call()) {
            run(temp, action(root), "scan", "code", root.toString(), "-o", "code.json");
        }

        // Workflow variables must not fill in missing Git properties.
        var report = readReport(temp.resolve("code.json"), Version.VERSION_17);
        var properties = report.at("/metadata/properties");
        assertEquals(List.of("revision"), properties.findValuesAsText("name"));
        assertEquals("main", properties.at("/0/value").asText());
    }

    @Test
    void allModulesAndLanguagesShareOneReport() throws Exception {
        // Run the packaged CLI against a writable copy of the multi-module checkout.
        Path root = Checkout.copy(temp.resolve("checkout"));
        run(temp, action(root), "scan", "code", root.toString(), "-o", "code.json");

        // Check the combined report against the analyzers in this distribution.
        var report = readReport(temp.resolve("code.json"), Version.VERSION_17);
        assertReferences(report);
        assertEquals(
                List.of("CBOMkit", "Sonar Cryptography Plugin"),
                report.at("/metadata/tools/services")
                        .valueStream()
                        .map(s -> s.get("name").asText())
                        .toList());
        assertEquals("build", report.at("/metadata/lifecycles/0/phase").asText());
        assertTrue(report.findValuesAsText("algorithmFamily").contains("SHA-2"));
        Checkout.assertFindings(report, Checkout.bundledLanguages());

        // The copied sources have no Git worktree, even in the simulated Actions workspace.
        assertTrue(report.at("/metadata/properties").isEmpty());

        // Check the working directory for unexpected output files.
        try (var files = Files.list(temp)) {
            assertEquals(
                    List.of(temp.resolve("code.json")),
                    files.filter(p -> p.toString().endsWith(".json")).toList());
        }
    }

    @Test
    void directoryReportsKeysCertificatesCredentialsAndConfiguration() throws Exception {
        // Scan the downloaded fixtures through the packaged launcher.
        var log =
                run(
                        temp,
                        action(FILE_FIXTURES),
                        "scan",
                        "dir",
                        FILE_FIXTURES.toString(),
                        "-o",
                        "dir.json");

        // Verify the report before inspecting individual asset types.
        var report = readReport(temp.resolve("dir.json"), Version.VERSION_17);
        assertReferences(report);
        assertEquals(1, report.at("/metadata/tools/services").size());
        assertFalse(report.path("metadata").has("lifecycles"));
        assertEquals(
                List.of("cbomkit:ccadbDate"),
                report.at("/metadata/properties").findValuesAsText("name"));

        // Index keys by path and credentials by rule so traversal order does not matter.
        var components = byReference(report);
        var keys = new HashMap<String, JsonNode>();
        var credentials = new HashMap<String, List<String>>();
        for (var component : components.values()) {
            var material = component.at("/cryptoProperties/relatedCryptoMaterialProperties");
            switch (material.path("type").asText()) {
                case "public-key", "private-key" -> {
                    assertEquals(1, component.at("/evidence/occurrences/0/line").asInt());
                    assertNull(keys.put(location(component), component));
                }
                case "credential" -> {
                    assertEquals(1, material.size());
                    var hits =
                            component
                                    .at("/evidence/occurrences")
                                    .valueStream()
                                    .map(o -> o.get("location").asText() + ":" + o.get("line"))
                                    .sorted()
                                    .toList();
                    assertNull(credentials.put(component.get("name").asText(), hits));
                }
            }
        }

        // Compare the reported key formats and credential locations with the fixture files.
        assertKey(keys, "private_key/rsa.pem", "private-key", "PEM");
        assertKey(keys, "encrypted_key/pbes2.pem", "private-key", "PEM");
        assertKey(keys, "secrets/rsa/ssh_rsa", "private-key", "OpenSSH");
        assertKey(keys, "secrets/rsa/ssh_rsa.pub", "public-key", "DER");
        assertKey(keys, "pqc_key/mlkem768_public.pem", "public-key", "DER");
        assertKey(keys, "certificate/cert.pem", "public-key", "DER");

        assertEquals(
                Map.of(
                        "credential@jwt",
                                List.of("secrets/jwt/test_jwt.txt:1", "secrets/jwt/test_jwt.txt:2"),
                        "credential@sendgrid-api-token", List.of("secrets/vendors/sendgrid.py:1")),
                credentials);

        // Check the relationships and ensure secrets stayed out of both output channels.
        assertKeyLinks(report, components, keys);
        assertConfiguration(report, components);
        assertRedacted(Files.readString(temp.resolve("dir.json")) + log);
    }

    private static void assertKey(
            Map<String, JsonNode> keys, String path, String type, String format) {
        var material = keys.get(path).at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertEquals(type, material.path("type").asText(), path);
        assertEquals(format, material.path("format").asText(), path);
        if (type.equals("private-key")) {
            assertFalse(material.has("value"), path);
        }
    }

    private static void assertKeyLinks(
            JsonNode report, Map<String, JsonNode> components, Map<String, JsonNode> keys) {
        // The encrypted envelope identifies the protection scheme but hides the key algorithm.
        var encrypted = keys.get("encrypted_key/pbes2.pem");
        var material = encrypted.at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertFalse(material.has("algorithmRef"));

        String schemeRef = material.at("/securedBy/algorithmRef").asText();
        var scheme = components.get(schemeRef);
        assertEquals("PBES2-AES-256-CBC", scheme.path("name").asText());
        assertEquals(List.of(schemeRef), dependsOn(report, encrypted));
        assertEquals(
                List.of("AES-256-CBC", "PBKDF2-HMAC-SHA-256"),
                dependsOn(report, scheme).stream()
                        .map(ref -> components.get(ref).get("name").asText())
                        .sorted()
                        .toList());

        // Follow the public key's algorithm reference and its dependency edge.
        var mlkem = keys.get("pqc_key/mlkem768_public.pem");
        var key = mlkem.at("/cryptoProperties/relatedCryptoMaterialProperties");
        String ref = key.get("algorithmRef").asText();
        assertEquals("ML-KEM-768", components.get(ref).get("name").asText());
        assertEquals(
                "ML-KEM",
                components
                        .get(ref)
                        .at("/cryptoProperties/algorithmProperties/algorithmFamily")
                        .asText());
        assertEquals(List.of(ref), dependsOn(report, mlkem));

        var links = key.get("relatedCryptographicAssets");
        assertEquals(1, links.size());
        assertEquals("algorithm", links.get(0).get("type").asText());
        assertEquals(ref, links.get(0).get("ref").asText());

        // Resolve the signing algorithm from the certificate.
        var certificate = report.findValue("certificateProperties");
        assertEquals("PEM", certificate.get("certificateFormat").asText());
        assertTrue(certificate.get("subjectName").asText().contains("CN=Linagora CA"));
        var signature = components.get(certificate.get("signatureAlgorithmRef").asText());
        assertEquals("1.2.840.113549.1.1.11", signature.at("/cryptoProperties/oid").asText());
        assertEquals(
                keys.get("certificate/cert.pem").get("bom-ref"),
                certificate.get("subjectPublicKeyRef"));
    }

    private static void assertConfiguration(JsonNode report, Map<String, JsonNode> components) {
        // Locate the OpenSSL configuration by its reported type.
        var configuration =
                components.values().stream()
                        .filter(c -> c.path("type").asText().equals("data"))
                        .findFirst()
                        .orElseThrow();
        assertEquals("openssl/openssl.cnf", configuration.path("name").asText());
        assertEquals("openssl", configuration.at("/data/0/name").asText());

        // Compare settings by scoped name.
        var settings = new HashMap<String, String>();
        configuration
                .at("/data/0/contents/properties")
                .forEach(p -> settings.put(p.path("name").asText(), p.path("value").asText()));
        assertEquals("TLSv1.2", settings.get("system_default_sect:MinProtocol"));
        assertEquals("X25519MLKEM768:X25519:P-256", settings.get("system_default_sect:Groups"));

        // Resolve the configured assets through the dependency graph.
        var configured = new HashMap<String, JsonNode>();
        for (String ref : dependsOn(report, configuration)) {
            var asset = components.get(ref);
            configured.put(asset.get("name").asText(), asset);
        }

        assertTrue(
                configured
                        .keySet()
                        .containsAll(
                                List.of(
                                        "TLSv1.2",
                                        "TLSv1.3",
                                        "TLS",
                                        "x25519",
                                        "ML-KEM-768",
                                        "ECDH-secp256r1",
                                        "SHA-256")));
        assertEquals(
                List.of("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"),
                configured
                        .get("TLSv1.3")
                        .at("/cryptoProperties/protocolProperties/cipherSuites")
                        .findValuesAsText("name"));
    }

    private static void assertRedacted(String output) throws Exception {
        // Failure messages deliberately omit credential text.
        var secrets = FILE_FIXTURES.resolve("secrets");
        var tokens = Pattern.compile("(?:SG\\.|eyJ)[A-Za-z0-9._-]+");
        for (String file : List.of("vendors/sendgrid.py", "jwt/test_jwt.txt")) {
            var matches = tokens.matcher(Files.readString(secrets.resolve(file)));
            assertTrue(matches.find(), file);
            do {
                assertFalse(output.contains(matches.group()), "Credential leaked from " + file);
            } while (matches.find());
        }
        assertFalse(output.contains(Files.readAllLines(secrets.resolve("rsa/ssh_rsa")).get(10)));
    }
}
