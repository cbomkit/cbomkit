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
package org.pqca.eval.cbom;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;

import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Keep the validated JSON for CEL. A round trip through Bom can change optional fields and links.
 */
final class CbomJson {
    private static final JsonMapper JSON =
            JsonMapper.builder()
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .enable(DeserializationFeature.USE_LONG_FOR_INTS) // CEL int is a signed long.
                    .build();

    private CbomJson() {}

    static Map<String, Object> read(Path file) throws IOException {
        var root = JSON.readTree(file.toFile());
        Version version =
                switch (root.path("specVersion").asText()) {
                    case "1.6" -> Version.VERSION_16;
                    case "1.7" -> Version.VERSION_17;
                    default ->
                            throw new IllegalArgumentException(
                                    "Expected CycloneDX specVersion 1.6 or 1.7");
                };
        var errors = new JsonParser().validate(root, version);
        if (!errors.isEmpty()) {
            throw new IllegalArgumentException(errors.getFirst().getMessage());
        }
        return JSON.convertValue(root, new TypeReference<>() {});
    }

    // Schema validation guarantees the shapes. Traversal defaults never change the CEL inputs.
    @SuppressWarnings("unchecked")
    static Map<String, Object> objectAt(Map<String, Object> parent, String... path) {
        for (String key : path) {
            parent = (Map<String, Object>) parent.getOrDefault(key, Map.of());
        }
        return parent;
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> objects(Map<String, Object> parent, String key) {
        return (List<Map<String, Object>>) parent.getOrDefault(key, List.of());
    }

    @SuppressWarnings("unchecked")
    static Map<String, List<String>> dependencies(Map<String, Object> bom) {
        var dependencies = new HashMap<String, List<String>>();
        for (var edge : objects(bom, "dependencies")) {
            var targets = (List<String>) edge.getOrDefault("dependsOn", List.of());
            dependencies
                    .computeIfAbsent((String) edge.get("ref"), ignored -> new ArrayList<>())
                    .addAll(targets);
        }
        return dependencies;
    }
}
