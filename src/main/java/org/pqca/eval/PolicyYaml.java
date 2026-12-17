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

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import org.pqca.files.Glob;

import java.io.IOException;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.Set;

/** Strict YAML input for migration rules and exceptions. Reject typos before evaluating a CBOM. */
final class PolicyYaml {
    private static final ObjectMapper YAML =
            new ObjectMapper(
                            YAMLFactory.builder()
                                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                                    .build())
                    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private PolicyYaml() {}

    static JsonNode read(String source) throws IOException {
        JsonNode node = YAML.readTree(source);
        if (!node.isObject()) {
            throw new IllegalArgumentException("Expected a YAML mapping");
        }
        return node;
    }

    static void fields(JsonNode node, Set<String> allowed) {
        if (!node.isObject()) {
            throw new IllegalArgumentException("Expected a YAML mapping");
        }
        node.fieldNames()
                .forEachRemaining(
                        field -> {
                            if (!allowed.contains(field)) {
                                throw new IllegalArgumentException(
                                        "Unexpected field '" + field + "'");
                            }
                        });
    }

    static String text(JsonNode node, String field) {
        var value = node.path(field);
        if (!value.isTextual() || value.textValue().isBlank()) {
            throw new IllegalArgumentException("Expected non-empty text for '" + field + "'");
        }
        return value.textValue();
    }

    static LocalDate date(JsonNode node, String field) {
        try {
            return LocalDate.parse(text(node, field));
        } catch (DateTimeParseException error) {
            throw new IllegalArgumentException("Expected YYYY-MM-DD for '" + field + "'", error);
        }
    }

    static int positive(JsonNode node, String field) {
        var value = node.path(field);
        if (!value.isIntegralNumber() || !value.canConvertToInt() || value.intValue() <= 0) {
            throw new IllegalArgumentException("Expected a positive integer for '" + field + "'");
        }
        return value.intValue();
    }

    static String path(JsonNode node) {
        String path = text(node, "path");
        if (!Glob.isValid(path)) {
            throw new IllegalArgumentException("Invalid path glob: " + path);
        }
        return path;
    }
}
