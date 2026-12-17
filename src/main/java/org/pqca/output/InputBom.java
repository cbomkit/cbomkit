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
package org.pqca.output;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;

/** Enrich the original JSON tree so optional fields outside the Java model survive. */
public record InputBom(Path path, Version version, ObjectNode document) {
    // CycloneDX bomLinkElementType. External elements cannot be resolved locally.
    private static final Pattern EXTERNAL_ELEMENT = Pattern.compile(
            "urn:cdx:[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}/[1-9][0-9]*#.+");
    private static final JsonMapper JSON =
            JsonMapper.builder()
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
                    .build();

    public static InputBom read(Path file, Path destination) throws IOException {
        Path path = file.toRealPath();
        Path output = destination.toAbsolutePath().normalize();
        if (Files.exists(output) && Files.isSameFile(path, output)) {
            throw new IOException("--bom and --output must be different files");
        }
        JsonNode root = JSON.readTree(path.toFile());
        if (!(root instanceof ObjectNode document)
                || !"CycloneDX".equals(root.path("bomFormat").asText())) {
            throw new IOException("Expected a CycloneDX JSON BOM for --bom");
        }
        Version version = switch (root.path("specVersion").asText()) {
            case "1.6" -> Version.VERSION_16;
            case "1.7" -> Version.VERSION_17;
            default -> throw new IOException("Expected CycloneDX specVersion 1.6 or 1.7");
        };
        if (root.has("signature")) {
            throw new IOException("Enrichment would invalidate the BOM signature");
        }
        var input = new InputBom(path, version, document);
        input.validate();
        return input;
    }

    private void validate() throws IOException {
        var errors = new JsonParser().validate(document, version);
        if (!errors.isEmpty()) {
            throw new IOException("Invalid CycloneDX BOM: " + errors.getFirst().getMessage());
        }
        // The schema cannot enforce document-wide uniqueness across nested components.
        var refs = new HashSet<String>();
        for (JsonNode ref : document.findValues("bom-ref")) {
            if (!refs.add(ref.asText())) {
                throw new IOException("Duplicate bom-ref in CycloneDX BOM: " + ref.asText());
            }
        }
        for (JsonNode edge : document.path("dependencies")) {
            requireReference(refs, edge.path("ref"));
            for (JsonNode target : edge.path("dependsOn")) {
                requireReference(refs, target);
            }
            for (JsonNode target : edge.path("provides")) {
                requireReference(refs, target);
            }
        }
    }

    private static void requireReference(Set<String> refs, JsonNode reference) throws IOException {
        String id = reference.asText();
        if (!refs.contains(id) && !EXTERNAL_ELEMENT.matcher(id).matches()) {
            throw new IOException("Unresolved CycloneDX dependency reference: " + id);
        }
    }

    void enrich(Path temporary) throws IOException {
        JsonNode scan = JSON.readTree(temporary.toFile());
        if (!version.getVersionString().equals(scan.path("specVersion").asText())) {
            throw new IOException("Scan and input BOM versions differ");
        }
        BigInteger revision = document.has("version")
                ? document.get("version").bigIntegerValue() : BigInteger.ONE;
        document.put("version", revision.add(BigInteger.ONE));
        if (!document.has("serialNumber")) {
            document.set("serialNumber", scan.get("serialNumber"));
        }
        for (String field : new String[]{"components", "dependencies"}) {
            if (scan.hasNonNull(field)) {
                document.withArray(field).addAll((ArrayNode) scan.get(field));
            }
        }

        ObjectNode metadata = document.withObjectProperty("metadata");
        JsonNode generated = scan.path("metadata");
        metadata.set("timestamp", generated.get("timestamp"));
        for (String field : new String[]{"lifecycles", "properties"}) {
            appendDistinct(metadata, field, generated.path(field));
        }
        // CycloneDX permits both the legacy tool array and the newer tools object.
        if (metadata.path("tools") instanceof ArrayNode tools) {
            if (tools.valueStream().noneMatch(tool -> "CBOMkit".equals(tool.path("name").asText()))) {
                tools.addObject().put("name", "CBOMkit").put("vendor", "PQCA");
            }
        } else {
            appendDistinct(metadata.withObjectProperty("tools"), "services",
                    generated.path("tools").path("services"));
        }
        validate();
        JSON.writerWithDefaultPrettyPrinter().writeValue(temporary.toFile(), document);
    }

    private static void appendDistinct(ObjectNode parent, String field, JsonNode additions) {
        for (JsonNode item : additions) {
            ArrayNode entries = parent.withArray(field);
            if (entries.valueStream().noneMatch(item::equals)) {
                entries.add(item);
            }
        }
    }
}
