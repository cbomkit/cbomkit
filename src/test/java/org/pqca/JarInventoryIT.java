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

import com.fasterxml.jackson.databind.JsonNode;

import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

class JarInventoryIT {
    @TempDir Path temp;

    private static byte[] jar(String name) throws Exception {
        var bytes = new ByteArrayOutputStream();
        try (var out = new JarOutputStream(bytes)) {
            out.putNextEntry(new JarEntry("META-INF/maven/example/" + name + "/pom.properties"));
            out.write(("groupId=example\nartifactId=" + name + "\nversion=1.0\n")
                    .getBytes(StandardCharsets.UTF_8));
        }
        return bytes.toByteArray();
    }

    private static String property(JsonNode file, String key) {
        for (var property : file.path("properties")) {
            if (property.path("name").asText().equals("cbomkit:jar:" + key)) {
                return property.path("value").asText();
            }
        }
        return null;
    }

    private static JsonNode file(JsonNode report, String path) {
        for (var item : report.path("components")) {
            if ("file".equals(item.path("type").asText())
                    && path.equals(item.at("/evidence/occurrences/0/location").asText())) {
                return item;
            }
        }
        throw new AssertionError("Missing " + path);
    }

    @Test
    void preservesGraphAndMatchesShippedJars() throws Exception {
        Path root = Files.createDirectory(temp.resolve("root"));
        Path lib = Files.createDirectory(root.resolve("lib"));
        byte[] checks = jar("checks");
        byte[] digests = jar("digests");
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(checks));
        Files.write(lib.resolve("renamed.jar"), checks);
        Files.write(lib.resolve("digests.jar"), digests);
        Files.write(lib.resolve("ignore.jar"), checks);
        Path layout = ImageIT.singleFileImage(temp.resolve("layout"), "lib/digests.jar", digests);
        for (var version : List.of(Version.VERSION_16, Version.VERSION_17)) {
            String original = """
                    {"bomFormat":"CycloneDX","specVersion":"%s","version":1,
                     "metadata":{"component":{"type":"application","name":"App","bom-ref":"app"}},
                     "components":[
                       {"type":"library","name":"checks","bom-ref":"checks","hashes":[{"alg":"SHA-256","content":"%s"}]},
                       {"type":"library","name":"digests","bom-ref":"digests","version":"1.0",
                        "purl":"pkg:maven/example/digests@1.0"}],
                     "dependencies":[{"ref":"app","dependsOn":["checks"]},{"ref":"checks","dependsOn":["digests"]}]}
                    """.formatted(version.getVersionString(), sha);
            Path input = Files.writeString(temp.resolve("input.json"), original);
            for (String command : List.of("dir","image")) {
                Path target = command.equals("dir") ? root : layout;
                Path output = temp.resolve("out.json");
                assertEquals(0, invoke(temp, Map.of(), "scan", command, target.toString(),
                        "--bom", input.toString(), "--identify-jars", "--ignore", "lib/ignore.jar",
                        "-o", output.toString()), () -> log(temp));
                var errors = new JsonParser().validate(output.toFile(), version);
                assertTrue(errors.isEmpty(), errors::toString);
                JsonNode report = JSON.readTree(output.toFile());
                assertEquals(JSON.readTree(original).get("dependencies"), report.get("dependencies"));
                assertEquals(original, Files.readString(input));
                assertFalse(report.toString().contains("ignore.jar"));
                var transitive = file(report, "lib/digests.jar");
                assertEquals("digests", property(transitive, "componentRef"));
                assertEquals("transitive", property(transitive, "relationship"));
                assertEquals("maven", property(transitive, "evidence"));
                if (command.equals("dir")) {
                    var direct = file(report, "lib/renamed.jar");
                    assertEquals("checks", property(direct, "componentRef"));
                    assertEquals("direct", property(direct, "relationship"));
                    assertEquals(sha, direct.at("/hashes/0/content").asText());
                }
            }
        }
    }

    @Test
    void conflictingAndNonRuntimeEvidenceDoesNotClaimOwnership() throws Exception {
        Path root = Files.createDirectory(temp.resolve("files"));
        for (String artifact : List.of("collision", "mismatch", "unknown", "test", "release", "version")) {
            Files.write(root.resolve(artifact + ".jar"), jar(artifact));
        }
        Files.writeString(root.resolve("broken.jar"), "not an archive");
        Files.writeString(temp.resolve("input.json"), """
                {"bomFormat":"CycloneDX","specVersion":"1.7","version":1,
                 "components":[
                  {"type":"library","name":"one","bom-ref":"one","purl":"pkg:maven/example/collision@1.0"},
                  {"type":"library","name":"two","bom-ref":"two",
                   "evidence":{"occurrences":[{"location":"collision.jar"}]}},
                  {"type":"library","name":"mismatch","bom-ref":"bad","purl":"pkg:maven/example/mismatch@1.0",
                   "hashes":[{"alg":"SHA-256","content":"%s"}]},
                  {"type":"library","name":"test","bom-ref":"test","purl":"pkg:maven/example/test@1.0",
                   "properties":[{"name":"maven:scope","value":"test"}]},
                  {"type":"library","name":"release","bom-ref":"path",
                   "evidence":{"occurrences":[{"location":"/release.jar"}]}},
                  {"type":"library","name":"version","bom-ref":"wrong","version":"2.0",
                   "evidence":{"occurrences":[{"location":"version.jar"}]}}
                 ]}
                """.formatted("0".repeat(64)));
        var result = scan(temp, "dir", "files", "out.json", "--bom", "input.json", "--identify-jars");
        Map.of("collision", "ambiguous", "mismatch", "hash-mismatch", "unknown", "unmatched",
                "broken", "unsupported-archive", "test", "test", "version", "coordinate-mismatch")
                .forEach((name, status) -> {
                    JsonNode record = file(result, name + ".jar");
                    assertEquals(status, property(record, "status"), name);
                    assertNull(property(record, "componentRef"));
                });
        assertEquals("path", property(file(result, "release.jar"), "evidence"));
        assertEquals("unknown", property(file(result, "release.jar"), "relationship"));
    }

    @Test
    void requiresExplicitOptInAndInput() throws Exception {
        Path root = Files.createDirectory(temp.resolve("root"));
        Files.write(root.resolve("checks.jar"), jar("checks"));
        assertEquals(2, invoke(temp, Map.of(), "scan", "dir", "root", "--identify-jars", "-o", "out.json"));
        Files.writeString(temp.resolve("input.json"), """
                {"bomFormat":"CycloneDX","specVersion":"1.7","version":1}
                """);
        var result = scan(temp, "dir", "root", "out.json", "--bom", "input.json");
        assertFalse(result.toString().contains("cbomkit:jar:"));
    }

    private JsonNode inspectJar(byte[] bytes, String fields) throws Exception {
        Path root = Files.createDirectory(temp.resolve("artifacts"));
        Files.write(root.resolve("release.jar"), bytes);
        Files.writeString(temp.resolve("input.json"), """
                {"bomFormat":"CycloneDX","specVersion":"1.7","version":1,
                 "components":[{"type":"library","bom-ref":"owner","version":"1.0",%s}]}
                """.formatted(fields));
        var result = scan(temp, "dir", "artifacts", "report.json", "--bom", "input.json", "--identify-jars");
        return file(result, "release.jar");
    }

    @Test
    void sha512MismatchOverridesMatchingMavenIdentity() throws Exception {
        var record = inspectJar(jar("lib"), """
                "name":"lib","purl":"pkg:maven/example/lib@1.0",
                "hashes":[{"alg":"SHA-512","content":"%s"}]
                """.formatted("0".repeat(128)));
        assertEquals("hash-mismatch", property(record, "status"));
        assertNull(property(record, "componentRef"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "pkg:generic/lib@1.0", "pkg:maven/example/lib@1.0?classifier=tests"})
    void digestIdentifiesOwnerWhenCoordinatesAreUnavailable(String purl) throws Exception {
        byte[] bytes = jar("lib");
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        var record = inspectJar(bytes, """
                "name":"lib","purl":"%s","hashes":[{"alg":"SHA-256","content":"%s"}]
                """.formatted(purl, sha));
        assertEquals("owner", property(record, "componentRef"));
        assertEquals("sha256", property(record, "evidence"));
    }

    @Test
    void stalePathDoesNotOverrideDeclaredArtifactIdentity() throws Exception {
        var record = inspectJar(jar("lib"), """
                "group":"other","name":"other-lib",
                "evidence":{"occurrences":[{"location":"release.jar"}]}
                """);
        assertEquals("coordinate-mismatch", property(record, "status"));
        assertNull(property(record, "componentRef"));
    }

    @Test
    void matchingSha512IdentifiesARenamedJarWithoutCoordinates() throws Exception {
        byte[] bytes = jar("lib");
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-512").digest(bytes));
        var record = inspectJar(bytes, """
                "name":"lib","hashes":[{"alg":"SHA-512","content":"%s"}]
                """.formatted(sha));
        assertEquals("owner", property(record, "componentRef"));
        assertEquals("sha512", property(record, "evidence"));
    }
}
