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
package org.pqca.eval;

import jakarta.annotation.Nonnull;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.json.JsonMapper;

import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Index the original JSON once. A round trip through Bom can change optional fields and links. */
final class Inventory {
    private static final JsonMapper JSON =
            JsonMapper.builder()
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .enable(DeserializationFeature.USE_LONG_FOR_INTS) // CEL int is a signed long.
                    .build();

    @Nonnull private final Map<?, ?> bom;
    @Nonnull private final List<Map<?, ?>> components = new ArrayList<>();
    @Nonnull private final Map<String, Map<?, ?>> byRef = new HashMap<>();
    @Nonnull private final Map<String, List<String>> dependencies = new HashMap<>();

    @Nonnull
    static Inventory read(@Nonnull Path file) throws IOException {
        try {
            JsonNode root = JSON.readTree(file.toFile());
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
            return new Inventory(root);
        } catch (IOException | IllegalArgumentException error) {
            throw new IOException("Invalid CBOM " + file + ": " + error.getMessage(), error);
        }
    }

    private Inventory(@Nonnull JsonNode root) {
        bom = JSON.convertValue(root, Map.class);
        if (bom.get("metadata") instanceof Map<?, ?> metadata
                && metadata.get("component") instanceof Map<?, ?> subject) {
            add(subject);
        }
        addChildren(bom);
        for (JsonNode edge : root.path("dependencies")) {
            String ref = edge.path("ref").asText();
            var targets = dependencies.computeIfAbsent(ref, ignored -> new ArrayList<>());
            edge.path("dependsOn").forEach(target -> targets.add(target.asText()));
        }
    }

    private void addChildren(@Nonnull Map<?, ?> parent) {
        if (parent.get("components") instanceof List<?> children) {
            for (Object child : children) {
                add((Map<?, ?>) child);
            }
        }
    }

    private void add(@Nonnull Map<?, ?> component) {
        components.add(component);
        if (component.get("bom-ref") instanceof String ref
                && byRef.putIfAbsent(ref, component) != null) {
            throw new IllegalArgumentException("Duplicate component bom-ref '" + ref + "'");
        }
        addChildren(component);
    }

    @Nonnull
    List<Map<?, ?>> components() {
        return components;
    }

    @Nonnull
    Map<String, Object> bindings(@Nonnull Map<?, ?> component) {
        var bindings = new HashMap<String, Object>();
        bindings.put("bom", bom);
        bindings.put("component", component);
        bindings.put("byRef", byRef);
        bindings.put("dependsOn", dependencies.getOrDefault(component.get("bom-ref"), List.of()));
        return bindings;
    }
}
