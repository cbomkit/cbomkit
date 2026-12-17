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
import jakarta.annotation.Nullable;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.json.JsonMapper;

import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Index the original JSON once. A round trip through Bom can change optional fields and links. */
final class CbomContext {
    private static final JsonMapper JSON =
            JsonMapper.builder()
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .enable(DeserializationFeature.USE_LONG_FOR_INTS) // CEL int is a signed long.
                    .build();

    @Nonnull private final Map<String, Object> bom;
    @Nonnull private final List<Component> components = new ArrayList<>();
    @Nonnull private final Map<String, Map<String, Object>> byRef = new HashMap<>();
    @Nonnull private final Map<String, List<String>> dependencies = new HashMap<>();
    @Nonnull final CryptoInventory crypto;

    /** A view of the same component that CEL sees through bom, component and byRef. */
    static final class Component {
        @Nonnull private final Map<String, Object> fields;

        private Component(@Nonnull Map<String, Object> fields) {
            this.fields = fields;
        }

        @Nullable
        String ref() {
            return (String) fields.get("bom-ref");
        }

        @Nonnull
        String name() {
            return (String) fields.get("name");
        }

        @Nonnull
        List<Map<String, Object>> occurrences() {
            return objects(objectAt(fields, "evidence"), "occurrences");
        }

        @Nonnull
        Map<String, Object> crypto(String... path) {
            return objectAt(objectAt(fields, "cryptoProperties"), path);
        }

        @Nonnull
        List<String> properties(String name) {
            return objects(fields, "properties").stream()
                    .filter(p -> name.equals(p.get("name")))
                    .map(p -> (String) p.get("value"))
                    .filter(value -> value != null && !value.isBlank())
                    .toList();
        }
    }

    @Nonnull
    static CbomContext read(@Nonnull Path file) throws IOException {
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
            return new CbomContext(root, version);
        } catch (IOException | IllegalArgumentException error) {
            throw new IOException("Invalid CBOM " + file + ": " + error.getMessage(), error);
        }
    }

    private CbomContext(@Nonnull JsonNode root, Version version) {
        bom = JSON.convertValue(root, new TypeReference<>() {});
        var subject = objectAt(bom, "metadata", "component");
        if (!subject.isEmpty()) {
            add(subject);
        }
        objects(bom, "components").forEach(this::add);
        for (JsonNode edge : root.path("dependencies")) {
            String ref = edge.path("ref").asText();
            var targets = dependencies.computeIfAbsent(ref, ignored -> new ArrayList<>());
            edge.path("dependsOn").forEach(target -> targets.add(target.asText()));
        }
        crypto =
                new CryptoInventory(components, byRef, dependencies, version == Version.VERSION_17);
    }

    // The CycloneDX schema verifies these field shapes before Jackson converts the tree for CEL.
    // Defaults apply only to traversal; omitted fields stay absent in the policy inputs.
    @Nonnull
    @SuppressWarnings("unchecked")
    static Map<String, Object> objectAt(
            @Nonnull Map<String, Object> parent, @Nonnull String... path) {
        for (String key : path) {
            parent = (Map<String, Object>) parent.getOrDefault(key, Map.of());
        }
        return parent;
    }

    @Nonnull
    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> objects(
            @Nonnull Map<String, Object> parent, @Nonnull String key) {
        return (List<Map<String, Object>>) parent.getOrDefault(key, List.of());
    }

    private void add(@Nonnull Map<String, Object> fields) {
        var component = new Component(fields);
        components.add(component);
        String ref = component.ref();
        if (ref != null && byRef.putIfAbsent(ref, fields) != null) {
            throw new IllegalArgumentException("Duplicate component bom-ref '" + ref + "'");
        }
        objects(fields, "components").forEach(this::add);
    }

    @Nonnull
    List<Component> components() {
        return components;
    }

    @Nonnull
    Map<String, Object> bindings(@Nonnull Component component, @Nonnull LocalDate asOf) {
        var chain = crypto.chain(component);
        var cert = crypto.certificate(component);
        return Map.of(
                "bom",
                bom,
                "component",
                component.fields,
                "byRef",
                byRef,
                "dependsOn",
                dependencies.getOrDefault(component.ref(), List.of()),
                "asOf",
                asOf.toString(),
                "key",
                crypto.keyFields(component),
                "certificate",
                cert == null ? Map.of() : cert.fields(),
                "chain",
                chain.issuers(),
                "chainResolved",
                chain.resolved());
    }
}
