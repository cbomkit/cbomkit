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
package org.pqca.detect.jar;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.pqca.files.ScanFile;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;

/** Correlate physical JARs with existing software nodes without inferring crypto use. */
public final class JarInventory {
    private final Map<String, List<JsonNode>> hashes = new HashMap<>();
    private final Map<String, List<JsonNode>> paths = new HashMap<>();
    private final Map<JarIdentity.Coordinates, List<JsonNode>> packages = new HashMap<>();
    private final Map<String, String> nonRuntime = new HashMap<>();
    private final Map<String, String> relationships = new HashMap<>();
    private final Map<String, ObjectNode> files = new TreeMap<>();

    public JarInventory(JsonNode input) {
        JsonNode root = input.at("/metadata/component");
        index(root);
        input.path("components").forEach(this::index);
        String subject = root.path("bom-ref").asText();
        if (!subject.isEmpty()) {
            trace(subject, input.path("dependencies"));
        }
    }

    private void index(JsonNode component) {
        component.path("components").forEach(this::index);
        String type = component.path("type").asText();
        if (!type.equals("library") && !type.equals("application") && !type.equals("framework")) {
            return;
        }
        String ref = component.path("bom-ref").asText();
        if ("excluded".equals(component.path("scope").asText())) {
            nonRuntime.put(ref, "excluded");
        }
        for (var property : component.path("properties")) {
            String name = property.path("name").asText();
            String value = property.path("value").asText();
            if (("cbomkit:jar:scope".equals(name) || "maven:scope".equals(name))
                    && ("test".equals(value) || "build".equals(value))) {
                nonRuntime.put(ref, value);
            }
        }
        for (var hash : component.path("hashes")) {
            String algorithm = hash.path("alg").asText();
            if ("SHA-256".equals(algorithm) || "SHA-512".equals(algorithm)) {
                String digest = hash.path("content").asText().toLowerCase(Locale.ROOT);
                hashes.computeIfAbsent(algorithm + ":" + digest, k -> new ArrayList<>()).add(component);
            }
        }
        if (component.has("purl")) {
            var id = JarIdentity.Coordinates.fromPurl(component.get("purl").asText());
            if (id != null) {
                packages.computeIfAbsent(id, k -> new ArrayList<>()).add(component);
            }
        }
        for (var occurrence : component.at("/evidence/occurrences")) {
            String path = occurrence.path("location").asText();
            if (path.startsWith("/")) {
                path = path.substring(1);
            }
            paths.computeIfAbsent(path, k -> new ArrayList<>()).add(component);
        }
    }

    private void trace(String root, JsonNode dependencies) {
        Map<String, List<String>> graph = new HashMap<>();
        for (var edge : dependencies) {
            var children = graph.computeIfAbsent(edge.path("ref").asText(), k -> new ArrayList<>());
            edge.path("dependsOn").forEach(ref -> children.add(ref.asText()));
        }
        // Breadth first so a direct edge wins even if a longer path exists.
        var queue = new ArrayDeque<String>();
        queue.add(root);
        relationships.put(root, "subject");
        while (!queue.isEmpty()) {
            String parent = queue.remove();
            String kind = parent.equals(root) ? "direct" : "transitive";
            for (String child : graph.getOrDefault(parent, List.of())) {
                if (!nonRuntime.containsKey(child) && relationships.putIfAbsent(child, kind) == null) {
                    queue.add(child);
                }
            }
        }
    }

    public void inspect(ScanFile file) {
        if (!file.path().toLowerCase(Locale.ROOT).endsWith(".jar")) {
            return;
        }
        ObjectNode result = JsonNodeFactory.instance.objectNode();
        result.put("bom-ref", UUID.randomUUID().toString());
        result.put("type", "file").put("name", file.path());
        result.putObject("evidence").putArray("occurrences").addObject().put("location", file.path());
        files.put(file.path(), result);
        JarIdentity identity;
        try {
            identity = JarIdentity.read(file.contents());
        } catch (IOException unreadable) {
            property(result, "status", "unreadable");
            return;
        }
        if (identity.sha256() != null) {
            result.putArray("hashes").addObject().put("alg", "SHA-256").put("content", identity.sha256());
        }
        if (identity.problem() != null) {
            property(result, "status", identity.problem());
            return;
        }
        var sha256 = hashes.getOrDefault("SHA-256:" + identity.sha256(), List.of());
        var sha512 = hashes.getOrDefault("SHA-512:" + identity.sha512(), List.of());
        List<JsonNode> maven = packages.getOrDefault(identity.maven(), List.of());
        List<JsonNode> location = paths.getOrDefault(file.path(), List.of());
        // A weaker claim must never silently override a conflicting digest or owner.
        Set<JsonNode> candidates = Collections.newSetFromMap(new IdentityHashMap<>());
        candidates.addAll(sha256);
        candidates.addAll(sha512);
        candidates.addAll(maven);
        candidates.addAll(location);
        if (candidates.size() != 1) {
            property(result, "status", candidates.isEmpty() ? "unmatched" : "ambiguous");
            return;
        }
        JsonNode owner = candidates.iterator().next();
        String ref = owner.path("bom-ref").asText();
        if (ref.isEmpty()) {
            property(result, "status", "missing-ref");
            return;
        }
        if (nonRuntime.containsKey(ref)) {
            property(result, "status", nonRuntime.get(ref));
            return;
        }
        for (var hash : owner.path("hashes")) {
            String actual = switch (hash.path("alg").asText()) {
                case "SHA-256" -> identity.sha256();
                case "SHA-512" -> identity.sha512();
                default -> null;
            };
            if (actual != null && !actual.equalsIgnoreCase(hash.path("content").asText())) {
                property(result, "status", "hash-mismatch");
                return;
            }
        }
        boolean verified = !sha256.isEmpty() || !sha512.isEmpty();
        if (identity.maven() != null && conflicts(owner, identity.maven(), verified)) {
            property(result, "status", "coordinate-mismatch");
            return;
        }
        property(result, "status", "matched");
        property(result, "componentRef", ref);
        property(result, "relationship", relationships.getOrDefault(ref, "unknown"));
        property(result, "evidence", !sha512.isEmpty() ? "sha512" : !sha256.isEmpty() ? "sha256"
                : !maven.isEmpty() ? "maven" : "path");
    }

    private static boolean conflicts(JsonNode owner, JarIdentity.Coordinates actual, boolean verified) {
        if (owner.has("version") && !actual.version().equals(owner.path("version").asText())) {
            return true;
        }
        if (owner.has("purl")) {
            // A classifier needs independent digest evidence, but its base coordinates must still agree.
            var declared = JarIdentity.Coordinates.fromPurl(owner.path("purl").asText(), verified);
            return declared == null ? !verified : !actual.equals(declared);
        }
        return (owner.has("group") && !actual.group().equals(owner.path("group").asText()))
                || ((!verified || owner.has("group")) && !actual.artifact().equals(owner.path("name").asText()));
    }

    private static void property(ObjectNode file, String key, String value) {
        file.withArray("properties").addObject().put("name", "cbomkit:jar:" + key).put("value", value);
    }

    public void appendTo(ObjectNode input) {
        if (!files.isEmpty()) {
            input.withArray("components").addAll(files.values());
        }
    }
}
