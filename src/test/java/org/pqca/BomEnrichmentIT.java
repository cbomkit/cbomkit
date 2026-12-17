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
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

class BomEnrichmentIT {
    @TempDir Path temp;

    private static final String INPUT = """
            {"bomFormat":"CycloneDX","specVersion":"%s","version":4,
             "serialNumber":"urn:uuid:12345678-1234-4234-8234-123456789abc",
             "metadata":{"component":{"type":"application","bom-ref":"app","name":"web"},
                         "tools":{"services":[{"name":"inventory"}]}},
             "components":[{"type":"library","bom-ref":"lib","name":"openssl","description":""}],
             "dependencies":[{"ref":"app","dependsOn":["lib"]}]}
            """;

    @Test
    void directoryAndImageRetainTheInputGraphAndVersion() throws Exception {
        String config = "[system_default_sect]\nMinProtocol=TLSv1.3\nGroups=X25519:prime256v1\n";
        Path root = Files.createDirectory(temp.resolve("root"));
        Files.writeString(root.resolve("openssl.cnf"), config);
        Path layout = ImageIT.singleFileImage(temp.resolve("layout"), "openssl.cnf",
                config.getBytes(StandardCharsets.UTF_8));
        for (Version version : List.of(Version.VERSION_16, Version.VERSION_17)) {
            String original = INPUT.formatted(version.getVersionString());
            Path input = Files.writeString(root.resolve("input.json"), original);
            JsonNode before = JSON.readTree(original);
            for (String command : List.of("dir", "image")) {
                Path target = command.equals("dir") ? root : layout;
                Path output = temp.resolve("out.json");
                assertEquals(0, invoke(temp, Map.of(), "scan", command, target.toString(),
                        "--bom", input.toString(), "-o", output.toString()), () -> log(temp));
                assertEquals(original, Files.readString(input));
                var errors = new JsonParser().validate(output.toFile(), version);
                assertTrue(errors.isEmpty(), errors::toString);
                JsonNode after = JSON.readTree(output.toFile());
                assertEquals(5, after.path("version").intValue());
                for (String pointer : List.of("/serialNumber", "/specVersion", "/metadata/component",
                        "/components/0", "/dependencies/0", "/metadata/tools/services/0")) {
                    assertEquals(before.at(pointer), after.at(pointer), pointer);
                }
                assertEquals("CBOMkit", after.at("/metadata/tools/services/1/name").asText());
                assertTrue(after.path("components").size() > 1);
                assertTrue(after.toString().contains("openssl.cnf"));
                assertFalse(after.toString().contains("input.json"));
            }
        }
    }

    @Test
    void rejectedInputsLeaveBothFilesUntouched() throws Exception {
        Path output = Files.writeString(temp.resolve("out.json"), "previous");
        Path input = temp.resolve("input.json");
        for (String invalid : List.of("bad JSON", "{}", INPUT.formatted("1.5"),
                INPUT.formatted("1.7").replace("\"lib\"", "\"app\""),
                INPUT.formatted("1.7").replace("\"library\"", "\"unknown-type\""))) {
            Files.writeString(input, invalid);
            assertNotEquals(0, invoke(temp, Map.of(), "scan", "dir", ".", "--bom", "input.json", "-o", "out.json"));
            assertEquals(invalid, Files.readString(input));
            assertEquals("previous", Files.readString(output));
        }
        String valid = INPUT.formatted("1.6");
        Files.writeString(input, valid);
        assertNotEquals(0, invoke(temp, Map.of(), "scan", "dir", ".", "--bom", "input.json",
                "--spec-version", "1.7", "-o", "out.json"));
        assertNotEquals(0, invoke(temp, Map.of(), "scan", "dir", ".", "--bom", "input.json", "-o", "input.json"));
        assertEquals(2, invoke(temp, Map.of(), "scan", "code", ".", "--bom", "input.json", "-o", "out.json"));
        assertEquals(valid, Files.readString(input));
        assertEquals("previous", Files.readString(output));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ref", "dependsOn", "provides"})
    void danglingLocalEdgesDoNotReplaceTheReport(String field) throws Exception {
        Path output = Files.writeString(temp.resolve("out.json"), "previous");
        Path input = temp.resolve("input.json");
        var bom = (ObjectNode) JSON.readTree(INPUT.formatted("1.7"));
        ObjectNode edge = bom.putArray("dependencies").addObject();
        edge.put("ref", "app");
        if (field.equals("ref")) {
            edge.put(field, "missing");
        } else {
            edge.putArray(field).add("missing");
        }
        Files.writeString(input, bom.toString());
        assertNotEquals(0, invoke(temp, Map.of(), "scan", "dir", ".", "--bom", "input.json",
                "-o", "out.json"));
        assertEquals("previous", Files.readString(output));
        assertEquals(bom, JSON.readTree(input.toFile()));
    }

    @Test
    void nestedComponentsServicesAndExternalLinksStayIntact() throws Exception {
        String original = """
                {"bomFormat":"CycloneDX","specVersion":"1.7","version":1,
                 "metadata":{"component":{"type":"application","name":"app","bom-ref":"app",
                   "components":[{"type":"library","name":"nested","bom-ref":"nested"}]}},
                 "services":[{"bom-ref":"api","name":"api"}],
                 "dependencies":[{"ref":"app","dependsOn":["nested","api"]},
                    {"ref":"nested","provides":["urn:cdx:12345678-1234-4234-8234-123456789abc/1#remote"]}]}
                """;
        Files.writeString(temp.resolve("input.json"), original);
        assertEquals(0, invoke(temp, Map.of(), "scan", "dir", ".", "--bom", "input.json",
                "-o", "out.json"), () -> log(temp));
        assertEquals(JSON.readTree(original).get("dependencies"),
                JSON.readTree(temp.resolve("out.json").toFile()).get("dependencies"));
    }
}
