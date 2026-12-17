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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.annotation.Nonnull;

import org.bouncycastle.asn1.sec.ECPrivateKey;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemWriter;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Stream;

class PackagedCliIT {
    @Nonnull static final Path CHECKOUT = Path.of("src/test/fixtures/checkout").toAbsolutePath();
    @Nonnull static final Path FILE_FIXTURES = Path.of("target/theia-fixtures").toAbsolutePath();
    @Nonnull static final ObjectMapper JSON = new ObjectMapper();

    @Nonnull
    static final Path CLI = Path.of("target/cbomkit-dist/cbomkit/cbomkit").toAbsolutePath();

    @Nonnull @TempDir Path temp;

    static int invoke(
            @Nonnull Path cwd,
            @Nonnull String command,
            @Nonnull String target,
            @Nonnull Path output,
            @Nonnull Map<String, String> env)
            throws Exception {
        return invoke(cwd, env, "scan", command, target, "-o", output.toString());
    }

    static int invoke(@Nonnull Path cwd, @Nonnull Map<String, String> env, @Nonnull String... args)
            throws Exception {
        return invokeLauncher(CLI, cwd, env, args);
    }

    static int invokeLauncher(
            @Nonnull Path launcher,
            @Nonnull Path cwd,
            @Nonnull Map<String, String> env,
            @Nonnull String... args)
            throws Exception {
        // Run the assembled launcher outside the source tree and without the action environment.
        var command = new ArrayList<>(List.of(launcher.toString()));
        command.addAll(List.of(args));
        ProcessBuilder builder =
                new ProcessBuilder(command)
                        .directory(cwd.toFile())
                        .redirectErrorStream(true)
                        .redirectOutput(cwd.resolve("cli.log").toFile());
        builder.environment()
                .keySet()
                .removeIf(k -> k.startsWith("GITHUB_") || k.startsWith("CBOMKIT_"));
        builder.environment().put("JAVA_HOME", System.getProperty("java.home"));
        builder.environment().putAll(env);
        Process process = builder.start();
        if (!process.waitFor(90, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            fail("Packaged CLI timed out");
        }
        return process.exitValue();
    }

    @Nonnull
    static JsonNode scan(
            @Nonnull Path cwd,
            @Nonnull String command,
            @Nonnull String target,
            @Nonnull String name,
            @Nonnull String... options)
            throws Exception {
        Path output = cwd.resolve(name);
        var args = new ArrayList<>(List.of("scan", command, target, "-o", output.toString()));
        args.addAll(List.of(options));
        assertEquals(0, invoke(cwd, Map.of(), args.toArray(String[]::new)), () -> log(cwd));
        JsonNode report = readReport(output, Version.VERSION_17);
        assertReferences(report);
        return report;
    }

    static void assertReferences(@Nonnull JsonNode report) {
        // Schema validation cannot detect dangling cross-component references.
        Map<String, JsonNode> components = byReference(report);
        for (JsonNode edge : report.path("dependencies")) {
            assertTrue(components.containsKey(edge.path("ref").asText()));
            for (JsonNode ref : edge.path("dependsOn")) {
                assertTrue(components.containsKey(ref.asText()));
            }
        }
        for (JsonNode links : report.findValues("relatedCryptographicAssets")) {
            for (JsonNode link : links) {
                assertTrue(components.containsKey(link.path("ref").asText()), link::toString);
            }
        }
    }

    @Nonnull
    static JsonNode readReport(@Nonnull Path output, @Nonnull Version expected) throws Exception {
        // Check the schema we requested, independently of the version the report claims.
        var errors = new JsonParser().validate(output.toFile(), expected);
        assertTrue(errors.isEmpty(), errors::toString);
        JsonNode report = JSON.readTree(output.toFile());
        assertEquals(expected.getVersionString(), report.path("specVersion").asText());
        assertTrue(report.path("serialNumber").asText().startsWith("urn:uuid:"));
        assertEquals("CBOMkit", report.at("/metadata/tools/services/0/name").asText());
        return report;
    }

    @Nonnull
    static String log(@Nonnull Path cwd) {
        try {
            return Files.readString(cwd.resolve("cli.log"));
        } catch (Exception error) {
            return error.toString();
        }
    }

    @Nonnull
    static List<String> toolNames(@Nonnull JsonNode report) {
        List<String> names = new ArrayList<>();
        report.at("/metadata/tools/services").forEach(s -> names.add(s.path("name").asText()));
        return names;
    }

    @Nonnull
    static Map<String, JsonNode> byReference(@Nonnull JsonNode report) {
        Map<String, JsonNode> result = new HashMap<>();
        for (JsonNode component : report.path("components")) {
            assertNull(
                    result.put(component.get("bom-ref").asText(), component), "Duplicate bom-ref");
        }
        return result;
    }

    @Nonnull
    private static Map<String, List<String>> codeFindings(@Nonnull JsonNode report) {
        var findings = new HashMap<String, List<String>>();
        for (JsonNode component : report.path("components")) {
            String name = component.get("name").asText();
            var hits = new ArrayList<String>();
            for (JsonNode hit : component.at("/evidence/occurrences")) {
                hits.add(hit.get("location").asText() + ":" + hit.get("line"));
            }
            assertNull(findings.put(name, hits.stream().sorted().toList()), "Duplicate " + name);
        }
        return findings;
    }

    /** Use the Maven dependency as the source of truth, independent of CLI discovery. */
    @Nonnull
    static List<String> bundledLanguages() {
        return Stream.of("java/Java", "python/Python", "csharp/CSharp", "go/Go", "cpp/Cpp")
                .filter(name -> PackagedCliIT.class.getResource("/org/pqca/indexing/" + name + "IndexService.class") != null)
                .filter(name -> PackagedCliIT.class.getResource("/org/pqca/scanning/" + name + "ScannerService.class") != null)
                .map(name -> name.substring(0, name.indexOf('/')))
                .toList();
    }

    private static void assertCheckoutFindings(@Nonnull JsonNode report, @Nonnull List<String> languages) {
        var findings = codeFindings(report);
        var sha256 = new ArrayList<String>();
        var sha384 = new ArrayList<String>();
        if (languages.contains("cpp")) {
            sha256.add("cpp/hash.c:6");
            sha384.add("cpp/include/hash.HPP:6");
        }
        if (languages.contains("java")) {
            sha256.add("first/src/Hash.java:7");
            sha384.add("second/src/Hash.java:7");
        }
        if (languages.contains("go")) {
            sha256.add("go/hash.go:8");
        }
        if (languages.contains("python")) {
            sha256.add("python/keys.py:5");
        }
        assertEquals(sha256, findings.getOrDefault("SHA-256", List.of()));
        assertEquals(sha384, findings.getOrDefault("SHA-384", List.of()));
        assertEquals(
                languages.contains("csharp") ? List.of("dotnet/Hash.cs:6") : List.of(),
                findings.getOrDefault("SHA-512", List.of()));
        assertEquals(
                languages.contains("cpp") ? List.of("cpp/cipher.cpp:6") : List.of(),
                findings.getOrDefault("AES-256-GCM", List.of()));
        assertEquals(
                languages.contains("python") ? List.of("python/keys.py:5") : List.of(),
                findings.getOrDefault("Fernet", List.of()));
    }

    @Test
    void allModulesAndLanguagesShareOneReport() throws Exception {
        JsonNode report = scan(temp, "code", CHECKOUT.toString(), "code.json");
        assertEquals(List.of("CBOMkit", "Sonar Cryptography Plugin"), toolNames(report));
        assertEquals("build", report.at("/metadata/lifecycles/0/phase").asText());
        assertTrue(report.findValuesAsText("algorithmFamily").contains("SHA-2"));
        assertCheckoutFindings(report, bundledLanguages());

        // A successful multi-module scan emits exactly the requested output.
        try (var files = Files.list(temp)) {
            assertEquals(
                    List.of("code.json"),
                    files.filter(p -> p.toString().endsWith(".json"))
                            .map(p -> p.getFileName().toString())
                            .toList());
        }
    }

    @ParameterizedTest
    @MethodSource("bundledLanguages")
    void oneLanguageLimitsTheScanToItsSources(String language) throws Exception {
        JsonNode report = scan(temp, "code", CHECKOUT.toString(), "code.json", "--language", language);
        assertCheckoutFindings(report, List.of(language));
    }

    @Test
    void selectedLanguagesShareAnAlgorithmWithoutRepeatingOccurrences() throws Exception {
        List<String> selected = bundledLanguages().stream().limit(2).toList();
        JsonNode report =
                scan(
                        temp, "code", CHECKOUT.toString(), "code.json",
                        "--language", selected.getFirst(), "--language", selected.getLast(),
                        "--language", selected.getFirst());
        assertCheckoutFindings(report, selected);
    }

    @Test
    void invalidLanguageSelectionsPreserveThePreviousReport() throws Exception {
        Path output = Files.writeString(temp.resolve("report.json"), "previous");
        List<String> bundled = bundledLanguages();
        var invalidNames = new ArrayList<>(List.of("java", "python", "csharp", "go", "cpp", "ruby", ""));
        invalidNames.removeAll(bundled);
        for (String invalid : invalidNames) {
            assertEquals(
                    2,
                    invoke(
                            temp, Map.of(), "scan", "code", CHECKOUT.toString(),
                            "--language", bundled.getFirst(), "--language", invalid, "-o", output.toString()),
                    () -> log(temp));
            assertTrue(log(temp).contains("Bundled languages: " + String.join(", ", bundled)), () -> log(temp));
            assertEquals("previous", Files.readString(output));
        }
        for (String command : List.of("dir", "image")) {
            assertEquals(
                    2,
                    invoke(
                            temp, Map.of(), "scan", command, CHECKOUT.toString(),
                            "--language", "java", "-o", output.toString()),
                    () -> log(temp));
            assertTrue(log(temp).contains("--language"), () -> log(temp));
            assertEquals("previous", Files.readString(output));
        }
    }

    @Test
    void directoryReportsKeysCertificatesCredentialsAndConfiguration() throws Exception {
        Path files = FILE_FIXTURES;
        JsonNode report = scan(temp, "dir", files.toString(), "dir.json");
        Map<String, JsonNode> components = byReference(report);

        // A directory scan runs none of the plugin's analyzers and cannot tell its phase.
        assertEquals(List.of("CBOMkit"), toolNames(report));
        assertFalse(report.path("metadata").has("lifecycles"));

        // Keys from PEM blocks and SSH lines point at their opening line and resolve an algorithm.
        var keys = new ArrayList<String>();
        for (JsonNode component : components.values()) {
            JsonNode material = component.at("/cryptoProperties/relatedCryptoMaterialProperties");
            String type = material.path("type").asText();
            if (type.equals("public-key") || type.equals("private-key")) {
                JsonNode occurrence = component.at("/evidence/occurrences/0");
                keys.add(
                        type
                                + " "
                                + occurrence.path("location").asText()
                                + " "
                                + material.path("format").asText());
                assertEquals(1, occurrence.path("line").asInt());
            }
        }
        assertTrue(
                keys.containsAll(
                        List.of(
                                "private-key private_key/rsa.pem PEM",
                                "private-key encrypted_key/pbes2.pem PEM",
                                "private-key secrets/rsa/ssh_rsa OpenSSH",
                                "public-key secrets/rsa/ssh_rsa.pub DER",
                                "public-key pqc_key/mlkem768_public.pem DER",
                                "public-key certificate/cert.pem DER")),
                keys::toString);

        // The encrypted key keeps its format and occurrence without a guessed algorithm. Its
        // envelope's scheme is reported as securedBy and references the KDF and the cipher.
        JsonNode encrypted =
                components.values().stream()
                        .filter(c -> location(c).equals("encrypted_key/pbes2.pem"))
                        .filter(c -> c.at("/cryptoProperties/assetType").asText().equals("related-crypto-material"))
                        .findFirst()
                        .orElseThrow();
        JsonNode material = encrypted.at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertFalse(material.has("algorithmRef"));
        assertFalse(material.has("value"));
        JsonNode scheme = components.get(material.at("/securedBy/algorithmRef").asText());
        assertEquals("PBES2-AES-256-CBC", scheme.path("name").asText());
        assertEquals(List.of(scheme.path("bom-ref").asText()), dependsOn(report, encrypted));
        var parts = new ArrayList<String>();
        for (String ref : dependsOn(report, scheme)) {
            parts.add(components.get(ref).path("name").asText());
        }
        assertEquals(List.of("AES-256-CBC", "PBKDF2-HMAC-SHA-256"), parts.stream().sorted().toList());

        // The ML-KEM key's reference and dependency name the same algorithm component.
        JsonNode mlkem =
                components.values().stream()
                        .filter(c -> location(c).equals("pqc_key/mlkem768_public.pem"))
                        .filter(c -> c.at("/cryptoProperties/assetType").asText().equals("related-crypto-material"))
                        .findFirst()
                        .orElseThrow();
        String algorithmRef =
                mlkem.at("/cryptoProperties/relatedCryptoMaterialProperties/algorithmRef").asText();
        assertEquals("ML-KEM-768", components.get(algorithmRef).path("name").asText());
        assertEquals(List.of(algorithmRef), dependsOn(report, mlkem));
        JsonNode links =
                mlkem.at("/cryptoProperties/relatedCryptoMaterialProperties/relatedCryptographicAssets");
        assertEquals(1, links.size());
        assertEquals("algorithm", links.get(0).path("type").asText());
        assertEquals(algorithmRef, links.get(0).path("ref").asText());
        assertEquals(
                "ML-KEM",
                components.get(algorithmRef).at("/cryptoProperties/algorithmProperties/algorithmFamily").asText());

        // The certificate resolves its subject key and its issuer's signature algorithm.
        JsonNode certificate =
                components.values().stream()
                        .filter(c -> c.at("/cryptoProperties/assetType").asText().equals("certificate"))
                        .findFirst()
                        .orElseThrow();
        JsonNode properties = certificate.at("/cryptoProperties/certificateProperties");
        assertEquals("PEM", properties.path("certificateFormat").asText());
        assertTrue(properties.path("subjectName").asText().contains("CN=Linagora CA"));
        JsonNode signature = components.get(properties.path("signatureAlgorithmRef").asText());
        assertEquals("1.2.840.113549.1.1.11", signature.at("/cryptoProperties/oid").asText());
        JsonNode subjectKey = components.get(properties.path("subjectPublicKeyRef").asText());
        assertEquals(
                "public-key",
                subjectKey.at("/cryptoProperties/relatedCryptoMaterialProperties/type").asText());

        // Credentials appear by type at their physical lines, and never as text from the file.
        Map<String, List<String>> credentials = new HashMap<>();
        for (JsonNode component : components.values()) {
            JsonNode credential = component.at("/cryptoProperties/relatedCryptoMaterialProperties");
            if (credential.path("type").asText().equals("credential")) {
                assertEquals(1, credential.size(), credential::toString);
                var hits = new ArrayList<String>();
                component.at("/evidence/occurrences")
                        .forEach(o -> hits.add(o.path("location").asText() + ":" + o.path("line")));
                credentials.put(component.path("name").asText(), hits.stream().sorted().toList());
            }
        }
        // Each credential is named after its Betterleaks rule. The decoded key is a key, not a
        // private-key credential.
        assertEquals(
                Map.of(
                        "credential@jwt",
                        List.of("secrets/jwt/test_jwt.txt:1", "secrets/jwt/test_jwt.txt:2"),
                        "credential@sendgrid-api-token",
                        List.of("secrets/vendors/sendgrid.py:1")),
                credentials);

        // The OpenSSL settings keep their section, and the configuration depends on its assets.
        JsonNode configuration =
                components.values().stream()
                        .filter(c -> c.path("type").asText().equals("data"))
                        .findFirst()
                        .orElseThrow();
        assertEquals("openssl/openssl.cnf", configuration.path("name").asText());
        assertEquals("openssl", configuration.at("/data/0/name").asText());
        var settings = new HashMap<String, String>();
        configuration
                .at("/data/0/contents/properties")
                .forEach(p -> settings.put(p.path("name").asText(), p.path("value").asText()));
        assertEquals("TLSv1.2", settings.get("system_default_sect:MinProtocol"));
        assertEquals("X25519MLKEM768:X25519:P-256", settings.get("system_default_sect:Groups"));
        var configured = new ArrayList<String>();
        for (String ref : dependsOn(report, configuration)) {
            configured.add(components.get(ref).path("name").asText());
        }
        assertTrue(
                configured.containsAll(
                        List.of(
                                "TLSv1.2",
                                "TLSv1.3",
                                "TLS",
                                "x25519",
                                "ML-KEM-768",
                                "ECDH-secp256r1",
                                "SHA-256")),
                configured::toString);
        JsonNode tls13 =
                components.values().stream()
                        .filter(c -> c.path("name").asText().equals("TLSv1.3"))
                        .findFirst()
                        .orElseThrow();
        var suites = new ArrayList<String>();
        tls13.at("/cryptoProperties/protocolProperties/cipherSuites")
                .forEach(s -> suites.add(s.path("name").asText()));
        assertEquals(List.of("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"), suites);

        // Search the serialized output itself. Failure messages deliberately omit credential text.
        String serialized = Files.readString(temp.resolve("dir.json"));
        String vendor = Files.readString(files.resolve("secrets/vendors/sendgrid.py"));
        var token = Pattern.compile("SG\\.[A-Za-z0-9._-]+").matcher(vendor);
        assertTrue(token.find());
        assertFalse(serialized.contains(token.group()), "CBOM contains the matched SendGrid token");
        for (String line : Files.readAllLines(files.resolve("secrets/jwt/test_jwt.txt"))) {
            var jwt = Pattern.compile("eyJ[A-Za-z0-9._-]+").matcher(line);
            if (jwt.find()) {
                assertFalse(serialized.contains(jwt.group()), "CBOM contains a matched JWT");
            }
        }
        assertFalse(
                serialized.contains(
                        Files.readAllLines(files.resolve("secrets/rsa/ssh_rsa")).get(10)));
    }

    @Test
    void derAndPemEncodingsOfOneKeyReportTheSameValue() throws Exception {
        // Encode the same ephemeral public key in both forms.
        Path root = Files.createDirectories(temp.resolve("ec/etc/keys"));
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        byte[] key = generator.generateKeyPair().getPublic().getEncoded();
        Files.write(root.resolve("public.der"), key);
        Files.writeString(
                root.resolve("public.pem"),
                "example\r\n\r\n-----BEGIN PUBLIC KEY-----\r\n"
                        + Base64.getEncoder().encodeToString(key)
                        + "\r\n-----END PUBLIC KEY-----\r\n");

        // The text key keeps its line and column. The binary key has only its path.
        JsonNode report = scan(temp, "dir", temp.resolve("ec").toString(), "ec.json");
        var components = byReference(report);
        var occurrences = new HashMap<String, JsonNode>();
        var values = new ArrayList<String>();
        for (JsonNode component : components.values()) {
            JsonNode material = component.at("/cryptoProperties/relatedCryptoMaterialProperties");
            if (material.path("type").asText().equals("public-key")) {
                assertEquals("DER", material.path("format").asText());
                values.add(material.path("value").asText());
                occurrences.put(location(component), component.at("/evidence/occurrences/0"));
            }
        }
        assertEquals(List.of(Base64.getEncoder().encodeToString(key)), values.stream().distinct().toList());
        assertEquals(
                JSON.readTree("{\"location\":\"etc/keys/public.der\"}"),
                occurrences.get("etc/keys/public.der"));
        assertEquals(
                JSON.readTree("{\"location\":\"etc/keys/public.pem\",\"line\":3,\"offset\":0}"),
                occurrences.get("etc/keys/public.pem"));

        // Both keys share the one curve algorithm.
        JsonNode algorithm =
                components.values().stream()
                        .filter(c -> c.at("/cryptoProperties/assetType").asText().equals("algorithm"))
                        .findFirst()
                        .orElseThrow();
        assertEquals(
                "secp256r1", algorithm.at("/cryptoProperties/algorithmProperties/curve").asText());
        assertEquals(
                "nist/P-256",
                algorithm.at("/cryptoProperties/algorithmProperties/ellipticCurve").asText());
        assertEquals(3, components.size());
    }

    @Test
    void explicitAndNamedP256KeysShareOneAlgorithm() throws Exception {
        Path root = Files.createDirectory(temp.resolve("ec"));
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = generator.generateKeyPair();
        SubjectPublicKeyInfo named = SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded());
        Files.write(root.resolve("named.pub"), named.getEncoded());

        // Encode the same key with the full parameters, as OpenSSL's -param_enc explicit does.
        X9ECParameters p256 = ECNamedCurveTable.getByName("secp256r1");
        SubjectPublicKeyInfo explicit =
                new SubjectPublicKeyInfo(
                        new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, p256),
                        named.getPublicKeyData());
        Files.write(root.resolve("explicit.pub"), explicit.getEncoded());
        ECPrivateKey privateKey =
                new ECPrivateKey(
                        p256.getN().bitLength(),
                        ((java.security.interfaces.ECPrivateKey) pair.getPrivate()).getS(),
                        named.getPublicKeyData(),
                        p256);
        try (PemWriter writer =
                new PemWriter(Files.newBufferedWriter(root.resolve("explicit.key")))) {
            writer.writeObject(new PemObject("EC PRIVATE KEY", privateKey.getEncoded()));
        }

        X500Name name = new X500Name("CN=explicit");
        Date now = new Date();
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

        var components = byReference(scan(temp, "dir", root.toString(), "ec.json"));
        var keys = new HashMap<String, String>();
        for (JsonNode component : components.values()) {
            JsonNode material = component.at("/cryptoProperties/relatedCryptoMaterialProperties");
            if (material.has("algorithmRef")) {
                keys.put(
                        material.path("type").asText() + " " + location(component),
                        material.get("algorithmRef").asText());
            }
        }
        String ref = keys.get("public-key named.pub");
        assertNotNull(ref);
        assertEquals(ref, keys.get("public-key explicit.pub"));
        assertEquals(ref, keys.get("private-key explicit.key"));
        assertEquals(ref, keys.get("public-key explicit.crt"));
        JsonNode algorithm = components.get(ref);
        assertEquals("EC-secp256r1", algorithm.path("name").asText());
        assertEquals(
                "secp256r1", algorithm.at("/cryptoProperties/algorithmProperties/curve").asText());
        var properties = components.values().stream()
                .map(c -> c.at("/cryptoProperties/certificateProperties"))
                .filter(JsonNode::isObject)
                .findFirst()
                .orElseThrow();
        var signature = components.get(properties.get("signatureAlgorithmRef").asText());
        assertEquals("ECDSA-secp256r1-SHA-256", signature.get("name").asText());
    }

    @Test
    void copiesOfOneCertificateBecomeOneComponent() throws Exception {
        // Operating systems store each CA certificate in a bundle and as its own file.
        String pem = Files.readString(Path.of("src/test/resources/fixtures/ec-certificate.pem"));
        Path root = Files.createDirectories(temp.resolve("certs/etc/ssl"));
        Files.writeString(root.resolve("ca.pem"), pem);
        Files.writeString(root.resolve("bundle.pem"), "# bundle\n" + pem + pem);
        Files.write(
                root.resolve("ca.der"),
                Base64.getMimeDecoder().decode(pem.replaceAll("-----[A-Z ]+-----", "")));
        JsonNode report = scan(temp, "dir", temp.resolve("certs").toString(), "certs.json");

        List<JsonNode> certificates = new ArrayList<>();
        List<JsonNode> keys = new ArrayList<>();
        for (JsonNode component : report.path("components")) {
            String type = component.at("/cryptoProperties/assetType").asText();
            String material =
                    component.at("/cryptoProperties/relatedCryptoMaterialProperties/type").asText();
            if (type.equals("certificate")) {
                certificates.add(component);
            } else if (material.equals("public-key")) {
                keys.add(component);
            }
        }
        assertEquals(1, certificates.size(), certificates::toString);
        assertEquals(1, keys.size(), keys::toString);

        // Each copy is an occurrence of the certificate and of its subject key.
        JsonNode certificate = certificates.getFirst();
        assertTrue(certificate.path("name").asText().matches("certificate@id:[0-9a-f]{64}"));
        assertFalse(certificate.at("/cryptoProperties/certificateProperties").has("certificateFormat"));
        var locations = new ArrayList<String>();
        certificate.at("/evidence/occurrences")
                .forEach(o -> locations.add(o.path("location").asText() + ":" + o.path("line").asText()));
        assertEquals(
                List.of("etc/ssl/bundle.pem:16", "etc/ssl/bundle.pem:2", "etc/ssl/ca.der:", "etc/ssl/ca.pem:1"),
                locations.stream().sorted().toList());
        assertEquals(4, keys.getFirst().at("/evidence/occurrences").size());
        assertEquals(
                keys.getFirst().path("bom-ref").asText(),
                certificate.at("/cryptoProperties/certificateProperties/subjectPublicKeyRef").asText());
    }

    @Nonnull
    static String location(@Nonnull JsonNode component) {
        return component.at("/evidence/occurrences/0/location").asText();
    }

    @Nonnull
    static List<String> dependsOn(@Nonnull JsonNode report, @Nonnull JsonNode component) {
        var refs = new ArrayList<String>();
        for (JsonNode edge : report.path("dependencies")) {
            if (edge.path("ref").equals(component.path("bom-ref"))) {
                edge.path("dependsOn").forEach(ref -> refs.add(ref.asText()));
            }
        }
        return refs;
    }

    @Test
    void version16KeepsFindingsWithoutVersion17Fields() throws Exception {
        for (var target : Map.of("code", CHECKOUT, "dir", FILE_FIXTURES).entrySet()) {
            Path output = temp.resolve(target.getKey() + ".json");
            assertEquals(
                    0,
                    invoke(
                            temp, Map.of(), "scan", target.getKey(), target.getValue().toString(),
                            "--spec-version", "1.6", "-o", output.toString()),
                    () -> log(temp));
            JsonNode report = readReport(output, Version.VERSION_16);
            if (target.getKey().equals("code")) {
                assertCheckoutFindings(report, bundledLanguages());
            } else {
                assertTrue(report.findValuesAsText("name").contains("SHA-256"));
            }
            assertTrue(report.findValues("algorithmFamily").isEmpty());
            assertTrue(report.findValues("ellipticCurve").isEmpty());
            assertTrue(report.findValues("relatedCryptographicAssets").isEmpty());
            if (target.getKey().equals("dir")) {
                assertFalse(report.path("metadata").has("lifecycles"));
                assertTrue(report.findValuesAsText("curve").contains("secp256r1"));
                assertFalse(report.findValues("algorithmRef").isEmpty());
            }
        }
    }

    @Test
    void directoryPhaseDescribesTheScannedFiles() throws Exception {
        JsonNode built =
                scan(temp, "dir", FILE_FIXTURES.toString(), "built.json", "--phase", "post-build");
        assertEquals(
                JSON.readTree("[{\"phase\":\"post-build\"}]"), built.at("/metadata/lifecycles"));
        assertEquals(List.of("CBOMkit"), toolNames(built));

        Path output = temp.resolve("deployed.json");
        assertEquals(
                0,
                invoke(
                        temp, Map.of(), "scan", "dir", "--phase", "operations",
                        "--spec-version", "1.6", FILE_FIXTURES.toString(), "-o", output.toString()),
                () -> log(temp));
        JsonNode deployed = readReport(output, Version.VERSION_16);
        assertEquals(
                JSON.readTree("[{\"phase\":\"operations\"}]"), deployed.at("/metadata/lifecycles"));
        assertEquals(List.of("CBOMkit"), toolNames(deployed));
        assertEquals(locations(built), locations(deployed));
    }

    @Test
    void invalidOrUnsupportedPhaseIsAUsageError() throws Exception {
        Path output = Files.writeString(temp.resolve("report.json"), "previous");
        for (String command : List.of("dir", "code", "image")) {
            String phase = command.equals("dir") ? "unknown" : "build";
            assertEquals(
                    2,
                    invoke(
                            temp, Map.of(), "scan", command, "target", "--phase", phase,
                            "-o", output.toString()),
                    () -> log(temp));
            assertTrue(log(temp).contains("--phase"), () -> log(temp));
            if (command.equals("dir")) {
                assertTrue(log(temp).contains("Unknown CycloneDX lifecycle phase 'unknown'"), () -> log(temp));
            }
            assertEquals("previous", Files.readString(output));
        }
    }

    @Test
    void packagedHelpAndOptionsWorkAtEachCommandLevel() throws Exception {
        // Help should work before any target or required options are supplied.
        for (String[] args :
                List.of(
                        new String[] {"--help"},
                        new String[] {"scan", "-h"},
                        new String[] {"scan", "code", "--help"},
                        new String[] {"scan", "dir", "--help"},
                        new String[] {"scan", "image", "--help"})) {
            assertEquals(0, invoke(temp, Map.of(), args));
            assertTrue(log(temp).startsWith("Usage: cbomkit"));
            if (args.length == 3) {
                assertTrue(log(temp).contains("--spec-version"));
                assertTrue(log(temp).contains("default: 1.7"));
                assertEquals(args[1].equals("dir"), log(temp).contains("--phase"));
                assertEquals(args[1].equals("code"), log(temp).contains("--language"));
                if (args[1].equals("code")) {
                    assertTrue(log(temp).contains("Select a language: " + String.join(", ", bundledLanguages())),
                            () -> log(temp));
                }
                // Only the scanners that run the file detectors report credentials.
                assertEquals(!args[1].equals("code"), log(temp).contains("--confidence"), () -> log(temp));
                assertEquals(!args[1].equals("code"), log(temp).contains("--ccadb"), () -> log(temp));
                assertEquals(!args[1].equals("code"), log(temp).contains("--trust-store"), () -> log(temp));
            }
        }

        // Accept long options before the target and reject missing arguments without a write.
        Path root = Files.createDirectory(temp.resolve("empty"));
        assertEquals(
                0,
                invoke(
                        temp, Map.of(), "scan", "dir", "--spec-version", "1.7",
                        "--output", "valid.json", root.toString()));
        readReport(temp.resolve("valid.json"), Version.VERSION_17);
        assertEquals(
                2,
                invoke(
                        temp, Map.of(), "scan", "dir", root.toString(), "--spec-version", "1.5",
                        "-o", "missing.json"));
        assertTrue(log(temp).contains("1.6 or 1.7"), () -> log(temp));
        assertEquals(
                2,
                invoke(
                        temp, Map.of(), "scan", "dir", root.toString(), "--confidence", "certain",
                        "-o", "missing.json"));
        assertTrue(log(temp).contains("low, medium or high"), () -> log(temp));
        assertEquals(2, invoke(temp, Map.of(), "scan", "dir", root.toString(),
                "--trust-store", "../roots", "-o", "missing.json"));
        assertTrue(log(temp).contains("--trust-store"), () -> log(temp));
        assertEquals(2, invoke(temp, Map.of(), "scan", "dir", root.toString()));
        assertEquals(2, invoke(temp, Map.of(), "scan", "dir", "-o", "missing.json"));
        assertEquals(2, invoke(temp, Map.of(), "scan", "bad-command"));
        assertFalse(Files.exists(temp.resolve("missing.json")));
    }

    @Test
    void confidenceSelectsWhichCredentialsAreReported() throws Exception {
        // A hard-coded password in code is a low-confidence generic match; a JWT is high.
        String jwt =
                Files.readAllLines(FILE_FIXTURES.resolve("secrets/jwt/test_jwt.txt")).stream()
                        .map(l -> l.replaceAll(".*?(eyJ[A-Za-z0-9._-]+).*", "$1"))
                        .filter(l -> l.startsWith("eyJ"))
                        .findFirst()
                        .orElseThrow();
        Path root = Files.createDirectories(temp.resolve("app"));
        Files.writeString(
                root.resolve("Login.java"),
                "class Login {\n    String password = \"Wint3r-Sun-42\";\n}\n");
        // This assignment matches both a low-confidence password and a medium API key.
        String value = "q7Xk2Lm9Rt" + "4Vb8Nz3Wc6";
        Files.writeString(root.resolve("app.conf"), "my_token.auth_password = \"" + value + "\"\n");
        Files.writeString(root.resolve("token.env"), "TOKEN=" + jwt + "\n");

        Map<String, List<String>> byLevel = new HashMap<>();
        for (String level : List.of("low", "medium", "high")) {
            var names = new ArrayList<String>();
            for (JsonNode component :
                    scan(temp, "dir", root.toString(), level + ".json", "--confidence", level)
                            .path("components")) {
                if (component
                        .at("/cryptoProperties/relatedCryptoMaterialProperties/type")
                        .asText()
                        .equals("credential")) {
                    names.add(component.path("name").asText());
                }
            }
            byLevel.put(level, names.stream().sorted().toList());
        }
        assertEquals(
                Map.of(
                        "low", List.of("credential@generic-password", "credential@jwt"),
                        "medium", List.of("credential@generic-api-key", "credential@jwt"),
                        "high", List.of("credential@jwt")),
                byLevel);
        // Medium is the default.
        JsonNode report = scan(temp, "dir", root.toString(), "default.json");
        assertFalse(report.toString().contains(value));
        assertEquals(
                byLevel.get("medium"),
                report.path("components").findValuesAsText("name").stream()
                        .filter(n -> n.startsWith("credential@"))
                        .sorted()
                        .toList());
    }

    @Test
    void ignorePatternsLeaveOutFilesFromDirectoryAndCodeScans() throws Exception {
        // The same key at the root, in the root testdata directory and in a nested one.
        String key = Files.readString(FILE_FIXTURES.resolve("pqc_key/mlkem768_public.pem"));
        Path root = temp.resolve("tree");
        for (String file :
                List.of("local.key", "sub/local.key", "testdata/a.pem", "src/testdata/b.pem")) {
            Files.createDirectories(root.resolve(file).getParent());
            Files.writeString(root.resolve(file), key);
        }
        assertEquals(
                List.of("local.key", "src/testdata/b.pem", "sub/local.key"),
                locations(scan(temp, "dir", root.toString(), "a.json", "--ignore", "testdata/")));
        assertEquals(
                List.of("local.key", "sub/local.key"),
                locations(scan(temp, "dir", root.toString(), "b.json", "--ignore", "**/testdata/")));
        assertEquals(
                List.of("sub/local.key"),
                locations(
                        scan(
                                temp,
                                "dir",
                                root.toString(),
                                "c.json",
                                "--ignore",
                                "*.pem",
                                "--ignore",
                                "/local.key")));

        // The ignore file applies with the options and is never reported itself, even though it
        // contains a key.
        Files.writeString(root.resolve(".cbomkitignore"), "# fixtures\ntestdata/\n" + key);
        assertEquals(
                List.of("src/testdata/b.pem"),
                locations(scan(temp, "dir", root.toString(), "d.json", "--ignore", "*.key")));

        // Ignored code never reaches the analyzers.
        Path checkout = temp.resolve("checkout");
        copyCheckout(checkout);
        Files.writeString(checkout.resolve(".cbomkitignore"), "python/\ngo/\n");
        JsonNode code = scan(temp, "code", checkout.toString(), "code.json",
                "--ignore", "second/", "--ignore", "dotnet/", "--ignore", "cpp/include/", "--ignore", "*.cpp");
        var expected = new ArrayList<String>();
        if (bundledLanguages().contains("cpp")) {
            expected.add("cpp/hash.c");
        }
        if (bundledLanguages().contains("java")) {
            expected.add("first/src/Hash.java");
        }
        assertEquals(expected, locations(code));
    }

    @Test
    void anInvalidIgnorePatternIsAUsageErrorWithoutAReport() throws Exception {
        Path root = Files.createDirectory(temp.resolve("root"));
        assertEquals(
                2,
                invoke(temp, Map.of(), "scan", "dir", root.toString(), "-o", "x.json", "--ignore", "[a"));
        assertTrue(log(temp).contains("Invalid ignore pattern '[a' in --ignore"), () -> log(temp));
        assertFalse(Files.exists(temp.resolve("x.json")));

        Files.writeString(root.resolve(".cbomkitignore"), "ok/\nsrc/{a,b\n");
        assertEquals(2, invoke(temp, Map.of(), "scan", "dir", root.toString(), "-o", "y.json"));
        assertTrue(log(temp).contains("in .cbomkitignore"), () -> log(temp));
        assertFalse(Files.exists(temp.resolve("y.json")));
    }

    @Nonnull
    static List<String> locations(@Nonnull JsonNode report) {
        var locations = new ArrayList<String>();
        for (JsonNode component : report.path("components")) {
            component.at("/evidence/occurrences")
                    .forEach(o -> locations.add(o.path("location").asText()));
        }
        return locations.stream().distinct().sorted().toList();
    }

    private static void copyCheckout(@Nonnull Path to) throws Exception {
        try (var paths = Files.walk(CHECKOUT)) {
            for (Path path : paths.toList()) {
                Path target = to.resolve(CHECKOUT.relativize(path));
                if (Files.isDirectory(path)) {
                    Files.createDirectories(target);
                } else {
                    Files.copy(path, target);
                }
            }
        }
    }

    @Test
    void emptyScansAndFailedScansHandleTheOutputPath() throws Exception {
        // An empty target produces a new schema-valid report, including on repeat invocations.
        Path empty = Files.createDirectory(temp.resolve("empty"));
        for (String command : List.of("code", "dir")) {
            assertTrue(
                    scan(temp, command, empty.toString(), "empty.json")
                            .path("components")
                            .isEmpty());
        }

        // The directory plugin excludes the output even when its previous contents are scannable.
        Files.copy(
                FILE_FIXTURES.resolve("pqc_key/mlkem768_public.pem"), empty.resolve("report.json"));
        assertTrue(
                scan(temp, "dir", empty.toString(), "empty/report.json")
                        .path("components")
                        .isEmpty());

        // A failure leaves a previous complete report available to its caller.
        String before = Files.readString(temp.resolve("empty.json"));
        assertNotEquals(
                0,
                invoke(
                        temp,
                        "dir",
                        temp.resolve("missing").toString(),
                        temp.resolve("empty.json"),
                        Map.of()));
        assertEquals(before, Files.readString(temp.resolve("empty.json")));
    }
}
