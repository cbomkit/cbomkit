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
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.cyclonedx.Version;
import org.pqca.output.CbomBuilder;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.pqca.scan.file.directory.DirectoryScanner;
import org.pqca.scan.file.image.ImageScanner;

/** Inspect the scanner's version-specific JSON without starting the CLI. */
final class ScanReports {
    static final ObjectMapper JSON = new ObjectMapper();
    static final String MATERIAL = "/cryptoProperties/relatedCryptoMaterialProperties";

    private ScanReports() {}

    static JsonNode directory(Path root) throws Exception {
        return directory(root, Version.VERSION_17);
    }

    static JsonNode directory(Path root, Version version) throws Exception {
        return scan(new DirectoryScanner(), root, version);
    }

    static JsonNode directoryAndImage(Path temp, Version version, Map<String, byte[]> files)
            throws Exception {
        // Use the same relative paths in the directory and image.
        Path root = Files.createDirectory(temp.resolve("root"));
        for (var entry : files.entrySet()) {
            Path file = root.resolve(entry.getKey());
            Files.createDirectories(file.getParent());
            Files.write(file, entry.getValue());
        }
        Path layout = temp.resolve("layout");
        OciImages.write(layout, files);

        // Compare all components, evidence and links after normalizing generated references.
        var report = directory(root, version);
        var image = scan(new ImageScanner(), layout, version);
        assertEquals(graph(report), graph(image));
        return report;
    }

    static JsonNode scan(ScannerPlugin scanner, Path root, Version version) throws Exception {
        // Run the scanner before choosing a report destination.
        var request = new ScanRequest(root.toString());
        var builder = new CbomBuilder(version).phase(scanner.defaultPhase());
        var metadata = scanner.scan(request, builder::add);

        // For scanners that measure coverage, verify that the fixtures reached the detectors.
        var coverage = metadata.coverage();
        if (coverage != null) {
            assertTrue(coverage.examined() > 0, coverage::toString);
        }

        // Keep each report separate from the fixtures and any other scan of the same root.
        Path output = Files.createTempFile("cbomkit-report-", ".json");
        try {
            builder.tools(metadata.tools()).properties(metadata.properties()).write(output);

            // Check the serialized relationships, including those added by the generator.
            var report = JSON.readTree(output.toFile());
            assertReferences(report);
            return report;
        } finally {
            Files.deleteIfExists(output);
        }
    }

    static void assertReferences(JsonNode report) {
        // Schema validation cannot detect dangling cross-component references.
        Map<String, JsonNode> components = byReference(report);
        for (JsonNode edge : report.path("dependencies")) {
            assertTrue(components.containsKey(edge.path("ref").asText()));
            for (JsonNode ref : edge.path("dependsOn")) {
                assertTrue(components.containsKey(ref.asText()));
            }
        }

        // Check the component-level links in addition to the dependency graph.
        for (JsonNode links : report.findValues("relatedCryptographicAssets")) {
            for (JsonNode link : links) {
                assertTrue(components.containsKey(link.path("ref").asText()), link::toString);
            }
        }
    }

    static Map<String, JsonNode> byReference(JsonNode report) {
        Map<String, JsonNode> result = new HashMap<>();
        for (JsonNode component : report.path("components")) {
            assertNull(
                    result.put(component.required("bom-ref").asText(), component),
                    "Duplicate bom-ref");
        }

        return result;
    }

    static String location(JsonNode component) {
        return component.at("/evidence/occurrences/0/location").asText();
    }

    static List<JsonNode> materials(JsonNode report, String type) {
        return report.path("components")
                .valueStream()
                .filter(c -> type.equals(c.at(MATERIAL + "/type").asText()))
                .toList();
    }

    static List<JsonNode> dependencies(JsonNode report, JsonNode component, String path) {
        var components = byReference(report);
        return dependsOn(report, component).stream()
                .map(components::get)
                .filter(c -> c.at(path).isObject())
                .toList();
    }

    static JsonNode algorithm(Map<String, JsonNode> components, JsonNode material) {
        return components.get(material.at(MATERIAL + "/algorithmRef").asText());
    }

    static JsonNode linkedMaterial(JsonNode report, JsonNode owner, String type) {
        return only(
                dependencies(report, owner, MATERIAL).stream()
                        .filter(c -> type.equals(c.at(MATERIAL + "/type").asText()))
                        .toList());
    }

    /** For fixtures with one related asset per role. */
    static Map<String, String> links(JsonNode signature) {
        return signature
                .at(MATERIAL + "/relatedCryptographicAssets")
                .valueStream()
                .collect(
                        Collectors.toMap(
                                link -> link.required("type").asText(),
                                link -> link.required("ref").asText()));
    }

    static String property(JsonNode signature, String name) {
        return only(signature
                        .path("properties")
                        .valueStream()
                        .filter(p -> name.equals(p.path("name").asText()))
                        .toList())
                .required("value")
                .asText();
    }

    static String ref(JsonNode component) {
        return component.required("bom-ref").asText();
    }

    static <T> T only(List<T> items) {
        assertEquals(1, items.size(), items::toString);
        return items.getFirst();
    }

    static List<String> locations(JsonNode report) {
        return report.path("components")
                .valueStream()
                .flatMap(c -> c.at("/evidence/occurrences").valueStream())
                .map(hit -> hit.path("location").asText())
                .distinct()
                .sorted()
                .toList();
    }

    static List<String> dependsOn(JsonNode report, JsonNode component) {
        var refs = new ArrayList<String>();
        for (JsonNode edge : report.path("dependencies")) {
            if (edge.path("ref").equals(component.path("bom-ref"))) {
                edge.path("dependsOn").forEach(ref -> refs.add(ref.asText()));
            }
        }

        return refs;
    }

    /** Compare directory and image components and relationships without random IDs or ordering. */
    static List<String> graph(JsonNode report) throws Exception {
        // Replace generated references with names based on the asset and its source paths.
        Map<String, String> refs = new HashMap<>();
        byReference(report)
                .forEach((ref, component) -> {
                    var paths =
                            component
                                    .at("/evidence/occurrences")
                                    .valueStream()
                                    .map(o -> o.path("location").asText())
                                    .sorted()
                                    .toList();
                    refs.put(
                            ref,
                            component.get("name").asText().replace("@" + ref, "")
                                    + "@"
                                    + component.at("/cryptoProperties/assetType").asText()
                                    + "@"
                                    + String.join(",", paths));
                });

        // Normalize copies so the original report stays available for evidence assertions.
        List<String> values = new ArrayList<>();
        for (String field : List.of("components", "dependencies")) {
            for (JsonNode node : report.path(field)) {
                JsonNode copy = node.deepCopy();
                if (copy.at("/evidence/occurrences").isArray()) {
                    var occurrences =
                            copy.at("/evidence/occurrences")
                                    .valueStream()
                                    .map(JsonNode::toString)
                                    .sorted()
                                    .toList();
                    ((ObjectNode) copy.get("evidence"))
                            .set("occurrences", JSON.valueToTree(occurrences));
                }

                if (copy.get("dependsOn") instanceof ArrayNode targets) {
                    var sorted =
                            targets.valueStream()
                                    .sorted(Comparator.comparing(ref -> refs.get(ref.asText())))
                                    .toList();
                    targets.removeAll().addAll(sorted);
                }

                String record = JSON.writeValueAsString(copy);
                for (var entry : refs.entrySet()) {
                    record = record.replace(entry.getKey(), entry.getValue());
                }
                values.add(record);
            }
        }

        return values.stream().sorted().toList();
    }
}
