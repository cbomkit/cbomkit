package org.cbomkit.cli;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import jakarta.annotation.Nonnull;

import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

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
            @Nonnull Path output)
            throws Exception {
        return invoke(cwd, command, target, output, Map.of());
    }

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
            @Nonnull String name)
            throws Exception {
        // Validate the JSON actually written by the packaged CLI against the 1.6 schema.
        Path output = cwd.resolve(name);
        assertEquals(0, invoke(cwd, command, target, output), () -> log(cwd));
        var errors = new JsonParser().validate(output.toFile(), Version.VERSION_16);
        assertTrue(errors.isEmpty(), errors::toString);
        JsonNode report = JSON.readTree(output.toFile());
        assertEquals("1.6", report.path("specVersion").asText());
        assertTrue(report.path("serialNumber").asText().startsWith("urn:uuid:"));
        assertEquals("CBOMkit", report.at("/metadata/tools/services/0/name").asText());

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

    @Nonnull
    static String log(@Nonnull Path cwd) {
        try {
            return Files.readString(cwd.resolve("cli.log"));
        } catch (Exception error) {
            return error.toString();
        }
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
    void directoryReportsMappedKeysAndOmitsDeferredFindings() throws Exception {
        // Check real key occurrences from both a PEM block and an SSH public key.
        Path files = FILE_FIXTURES;
        JsonNode report = scan(temp, "dir", files.toString(), "dir.json");
        Map<String, JsonNode> components = byReference(report);
        var keyPaths = new ArrayList<String>();
        for (JsonNode component : components.values()) {
            String type =
                    component.at("/cryptoProperties/relatedCryptoMaterialProperties/type").asText();
            if (type.equals("public-key") || type.equals("private-key")) {
                JsonNode occurrence = component.at("/evidence/occurrences/0");
                keyPaths.add(type + " " + occurrence.path("location").asText());
                assertEquals(1, occurrence.path("line").asInt());
            }
        }
        assertTrue(
                keyPaths.containsAll(
                        List.of(
                                "private-key private_key/rsa.pem",
                                "public-key secrets/rsa/ssh_rsa.pub",
                                "public-key pqc_key/mlkem768_public.pem")),
                keyPaths::toString);

        // These inputs have no matching file or credential nodes in the current library.
        String serialized = Files.readString(temp.resolve("dir.json"));
        assertFalse(serialized.contains("certificate/cert.pem"));
        assertFalse(serialized.contains("encrypted_key/pbes2.pem"));
        assertFalse(serialized.contains("openssl/openssl.cnf"));
        assertFalse(serialized.contains("secrets/jwt/"));
        assertFalse(serialized.contains("secrets/vendors/"));
        assertFalse(serialized.contains("certificateProperties"));

        // Search the serialized output itself. Failure messages deliberately omit credential text.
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
    void namedCurveKeyKeepsItsTextLocationAndOmitsBinaryEvidence() throws Exception {
        // Encode the same ephemeral public key in both forms so the DER case exercises the location
        // gap.
        Path root = Files.createDirectory(temp.resolve("ec"));
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        byte[] key = generator.generateKeyPair().getPublic().getEncoded();
        Files.write(root.resolve("public.der"), key);
        Files.writeString(
                root.resolve("public.pem"),
                "example\r\n\r\n-----BEGIN PUBLIC KEY-----\r\n"
                        + Base64.getEncoder().encodeToString(key)
                        + "\r\n-----END PUBLIC KEY-----\r\n");

        // Both the key and its curve algorithm should point at the opening PEM line.
        JsonNode report = scan(temp, "dir", root.toString(), "ec.json");
        var components = byReference(report);
        assertEquals(2, components.size());
        for (JsonNode component : components.values()) {
            JsonNode occurrences = component.at("/evidence/occurrences");
            assertEquals(1, occurrences.size());
            assertEquals("public.pem", occurrences.at("/0/location").asText());
            assertEquals(3, occurrences.at("/0/line").asInt());
            assertEquals(0, occurrences.at("/0/offset").asInt(-1));
        }
        JsonNode algorithm = components.get(report.at("/dependencies/0/dependsOn/0").asText());
        assertEquals(
                "secp256r1", algorithm.at("/cryptoProperties/algorithmProperties/curve").asText());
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
        }

        // Accept long options before the target and reject missing arguments without a write.
        Path root = Files.createDirectory(temp.resolve("empty"));
        assertEquals(
                0,
                invoke(temp, Map.of(), "scan", "dir", "--output", "valid.json", root.toString()));
        assertTrue(
                new JsonParser()
                        .validate(temp.resolve("valid.json").toFile(), Version.VERSION_16)
                        .isEmpty());
        assertEquals(2, invoke(temp, Map.of(), "scan", "dir", root.toString()));
        assertEquals(2, invoke(temp, Map.of(), "scan", "dir", "-o", "missing.json"));
        assertEquals(2, invoke(temp, Map.of(), "scan", "bad-command"));
        assertFalse(Files.exists(temp.resolve("missing.json")));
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
                        temp.resolve("empty.json")));
        assertEquals(before, Files.readString(temp.resolve("empty.json")));
    }
}
