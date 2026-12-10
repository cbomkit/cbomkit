package org.cbomkit.cli;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

class PackagedCliIT {
    static final Path CHECKOUT = Path.of("src/test/fixtures/checkout").toAbsolutePath();
    static final Path FILE_FIXTURES = Path.of("target/theia-fixtures").toAbsolutePath();
    static final ObjectMapper JSON = new ObjectMapper();
    private static final Path CLI = Path.of("target/cbomkit-dist/cbomkit/cbomkit").toAbsolutePath();
    @TempDir Path temp;

    static int invoke(Path cwd, String command, String target, Path output) throws Exception {
        return invoke(cwd, command, target, output, Map.of());
    }

    static int invoke(Path cwd, String command, String target, Path output, Map<String, String> env)
            throws Exception {
        // Run the assembled launcher from outside the source tree and without the action
        // environment.
        ProcessBuilder builder =
                new ProcessBuilder(CLI.toString(), "scan", command, target, "-o", output.toString())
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

    static JsonNode scan(Path cwd, String command, String target, String name) throws Exception {
        // Validate the JSON actually written by the packaged CLI against the 1.6 schema.
        Path output = cwd.resolve(name);
        assertEquals(0, invoke(cwd, command, target, output), () -> log(cwd));
        var errors = new JsonParser().validate(output.toFile(), Version.VERSION_16);
        assertTrue(errors.isEmpty(), errors::toString);
        JsonNode report = JSON.readTree(output.toFile());
        assertEquals("1.6", report.path("specVersion").asText());

        // Schema validation cannot detect dangling cross-component references.
        Map<String, JsonNode> components = byReference(report);
        for (JsonNode edge : report.path("dependencies")) {
            assertTrue(components.containsKey(edge.path("ref").asText()));
            for (JsonNode ref : edge.path("dependsOn")) {
                assertTrue(components.containsKey(ref.asText()));
            }
        }
        return report;
    }

    private static String log(Path cwd) {
        try {
            return Files.readString(cwd.resolve("cli.log"));
        } catch (Exception error) {
            return error.toString();
        }
    }

    static Map<String, JsonNode> byReference(JsonNode report) {
        Map<String, JsonNode> result = new HashMap<>();
        for (JsonNode component : report.path("components")) {
            assertNull(
                    result.put(component.get("bom-ref").asText(), component), "Duplicate bom-ref");
        }
        return result;
    }

    @Test
    void allModulesAndLanguagesShareOneReport() throws Exception {
        // Drive the sibling Hash.java modules and the two other analyzers through the same
        // invocation.
        JsonNode report = scan(temp, "code", CHECKOUT.toString(), "code.json");
        var findings = new ArrayList<String>();
        for (JsonNode component : report.path("components")) {
            for (JsonNode hit : component.at("/evidence/occurrences")) {
                findings.add(
                        component.get("name").asText()
                                + " "
                                + hit.get("location").asText()
                                + ":"
                                + hit.get("line"));
            }
        }
        assertTrue(
                findings.containsAll(
                        List.of(
                                "SHA-256 first/src/Hash.java:5",
                                "SHA-384 second/src/Hash.java:5",
                                "Fernet python/keys.py:3",
                                "SHA-512 dotnet/Hash.cs:4")),
                findings::toString);

        // A successful multi-module scan emits exactly the requested output.
        try (var files = Files.list(temp)) {
            assertEquals(
                    List.of("code.json"),
                    files.filter(p -> p.toString().endsWith(".json"))
                            .map(p -> p.getFileName().toString())
                            .toList());
        }
    }

    @Test
    void directoryReportsCertificateKeyTlsAndRedactedSecretLocations() throws Exception {
        // Resolve both certificate fields to actual asset types, including the public-key
        // algorithm.
        Path files = FILE_FIXTURES;
        JsonNode report = scan(temp, "dir", files.toString(), "dir.json");
        var components = byReference(report);
        JsonNode certificate =
                components.values().stream()
                        .filter(
                                c ->
                                        c.at("/cryptoProperties/assetType")
                                                .asText()
                                                .equals("certificate"))
                        .findFirst()
                        .orElseThrow();
        var properties = certificate.at("/cryptoProperties/certificateProperties");
        JsonNode key = components.get(properties.get("subjectPublicKeyRef").asText());
        assertEquals(
                "public-key",
                key.at("/cryptoProperties/relatedCryptoMaterialProperties/type").asText());
        assertEquals("certificate/cert.pem", key.at("/evidence/occurrences/0/location").asText());
        assertEquals(
                "algorithm",
                components
                        .get(properties.get("signatureAlgorithmRef").asText())
                        .at("/cryptoProperties/assetType")
                        .asText());
        assertTrue(
                components.values().stream()
                        .anyMatch(
                                c ->
                                        c.at(
                                                                "/cryptoProperties/relatedCryptoMaterialProperties/type")
                                                        .asText()
                                                        .equals("private-key")
                                                && c.at("/evidence/occurrences/0/location")
                                                        .asText()
                                                        .equals("private_key/rsa.pem")));

        // Check the configured protocol bounds and both generations of cipher-suite settings.
        JsonNode config =
                components.values().stream()
                        .filter(c -> c.path("type").asText().equals("file"))
                        .findFirst()
                        .orElseThrow();
        Map<String, String> settings = new HashMap<>();
        config.path("properties")
                .forEach(p -> settings.put(p.get("name").asText(), p.get("value").asText()));
        String prefix = "cbomkit:openssl:system_default_sect:";
        assertEquals("TLSv1.2", settings.get(prefix + "MinProtocol"));
        assertEquals("TLSv1.3", settings.get(prefix + "MaxProtocol"));
        assertEquals(
                "ECDHE-ECDSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384",
                settings.get(prefix + "CipherString"));
        assertEquals(
                "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256",
                settings.get(prefix + "Ciphersuites"));

        // Track the seven public fixture files by rule and line, including duplicate matches and
        // known misses.
        List<String> hits = new ArrayList<>();
        for (JsonNode component : components.values()) {
            for (JsonNode property : component.path("properties")) {
                String location = component.at("/evidence/occurrences/0/location").asText();
                if (location.startsWith("secrets/")
                        && property.get("name").asText().equals("cbomkit:secretsifter:rule")) {
                    hits.add(
                            location
                                    + ":"
                                    + component.at("/evidence/occurrences/0/line")
                                    + " "
                                    + property.get("value").asText());
                }
            }
        }
        assertEquals(
                List.of(
                        "secrets/jwt/test_jwt.txt:1 JWT_TOKEN_001",
                        "secrets/jwt/test_jwt.txt:2 JWT_TOKEN_001",
                        "secrets/rsa/ssh_rsa:1 PEM_PRIVKEY_001",
                        "secrets/rsa/ssh_rsa:11 SQUARE_KEY_001",
                        "secrets/vendors/sendgrid.py:1 GENERIC_KV",
                        "secrets/vendors/sendgrid.py:1 SENDGRID_KEY_001"),
                hits.stream().sorted().toList());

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
    void structuredSecretsUseSourceLinesAndSafeRuleNames() throws Exception {
        // Put a fixture token in a JSON key as well as a value to exercise upstream's dynamic
        // display names.
        String line =
                Files.readAllLines(FILE_FIXTURES.resolve("secrets/jwt/test_jwt.txt")).getFirst();
        var matcher = Pattern.compile("eyJ[A-Za-z0-9._-]+").matcher(line);
        assertTrue(matcher.find());
        String token = matcher.group();
        Path root = Files.createDirectory(temp.resolve("structured"));
        Files.writeString(
                root.resolve("settings.json"),
                "{\n  \"" + token + "\": {\n    \"access_token\": \"" + token + "\"\n  }\n}\n");

        // A structural finding's line is the value's location even if the same token also names an
        // object.
        JsonNode report = scan(temp, "dir", root.toString(), "structured.json");
        assertFalse(report.toString().contains(token), "JSON field name exposed the credential");
        var structural =
                byReference(report).values().stream()
                        .filter(c -> c.path("name").asText().equals("JSON_WALK"))
                        .toList();
        assertFalse(structural.isEmpty());
        for (JsonNode finding : structural) {
            assertEquals(3, finding.at("/evidence/occurrences/0/line").asInt());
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

        // A failure leaves a previous complete report available to its caller.
        String before = Files.readString(temp.resolve("empty.json"));
        assertNotEquals(
                0,
                invoke(
                        temp,
                        "dir",
                        temp.resolve("missing").toString(),
                        temp.resolve("empty.json")));
        assertEquals(before, Files.readString(temp.resolve("empty.json")));
    }
}
