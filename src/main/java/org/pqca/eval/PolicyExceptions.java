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

import jakarta.annotation.Nullable;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;

import org.pqca.eval.Evaluation.ExceptionResult;
import org.pqca.eval.cbom.Component;
import org.pqca.files.Glob;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Per-evaluation audit. Every exception sees the original finding, including overlapping approvals.
 */
final class PolicyExceptions {
    private static final YAMLMapper YAML =
            YAMLMapper.builder()
                    .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                    .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .build();
    private static final List<String> SELECTORS =
            List.of("certificateSha256", "publicKeySha256", "path");
    private final List<Entry> entries = new ArrayList<>();

    static PolicyExceptions read(@Nullable Path file, LocalDate asOf) throws IOException {
        var approvals = new PolicyExceptions();
        if (file == null) {
            return approvals;
        }
        try {
            var root = YAML.readTree(file.toFile());
            if (root.size() != 1 || !root.path("exceptions").isArray()) {
                throw new IllegalArgumentException("Expected an exceptions list");
            }
            for (var entry : root.get("exceptions")) {
                approvals.entries.add(Entry.parse(entry, asOf));
            }
            return approvals;
        } catch (IOException | IllegalArgumentException error) {
            throw new IOException("Invalid exceptions " + file + ": " + error.getMessage(), error);
        }
    }

    private record Entry(
            String rule,
            String selector,
            String value,
            String reason,
            LocalDate expires,
            boolean expired,
            List<Finding> matches) {
        static Entry parse(JsonNode node, LocalDate asOf) {
            var selectors = SELECTORS.stream().filter(node::has).toList();
            if (selectors.size() != 1) {
                throw new IllegalArgumentException("Expected exactly one of " + SELECTORS);
            }
            String selector = selectors.getFirst();
            if (node.size() != 4) {
                throw new IllegalArgumentException(
                        "Expected rule, reason, expires and one selector");
            }
            String value = text(node, selector);
            if (selector.equals("path") && !Glob.isValid(value)) {
                throw new IllegalArgumentException("Invalid path glob: " + value);
            }
            if (!selector.equals("path") && !value.matches("[0-9a-fA-F]{64}")) {
                throw new IllegalArgumentException(selector + " must contain 64 hex digits");
            }
            LocalDate expires;
            try {
                expires = LocalDate.parse(text(node, "expires"));
            } catch (DateTimeParseException error) {
                throw new IllegalArgumentException("Expected YYYY-MM-DD for 'expires'", error);
            }
            return new Entry(
                    text(node, "rule"),
                    selector,
                    value,
                    text(node, "reason"),
                    expires,
                    !asOf.isBefore(expires),
                    new ArrayList<>());
        }

        private static String text(JsonNode node, String field) {
            String value = node.path(field).textValue();
            if (value == null || value.isBlank()) {
                throw new IllegalArgumentException("Expected non-empty text for '" + field + "'");
            }
            return value;
        }

        @Nullable
        Finding match(Finding finding, Component component) {
            return switch (selector) {
                case "path" -> {
                    var evidence =
                            finding.occurrences().stream()
                                    .filter(
                                            o ->
                                                    o.get("location") instanceof String location
                                                            && Glob.matches(value, location))
                                    .toList();
                    yield evidence.isEmpty() ? null : finding.withOccurrences(evidence);
                }
                case "certificateSha256" -> component.matchesCertificate(value) ? finding : null;
                case "publicKeySha256" -> component.matchesPublicKey(value) ? finding : null;
                default -> throw new IllegalStateException(selector);
            };
        }

        ExceptionResult result() {
            String status = expired ? "expired" : matches.isEmpty() ? "unmatched" : "accepted";
            return new ExceptionResult(
                    rule,
                    selector,
                    value,
                    reason,
                    expires.toString(),
                    status,
                    List.copyOf(matches));
        }
    }

    Optional<Finding> apply(Finding finding, Component component) {
        if (entries.isEmpty()) {
            return Optional.of(finding);
        }
        var accepted = new HashSet<Map<String, Object>>();
        boolean suppressed = false;
        for (var entry : entries) {
            if (!entry.rule.equals(finding.rule())) {
                continue;
            }
            var match = entry.match(finding, component);
            if (match != null) {
                entry.matches.add(match);
                if (!entry.expired) {
                    suppressed = true;
                    accepted.addAll(match.occurrences());
                }
            }
        }
        if (!suppressed) {
            return Optional.of(finding);
        }
        var remaining = finding.occurrences().stream().filter(o -> !accepted.contains(o)).toList();
        return remaining.isEmpty()
                ? Optional.empty()
                : Optional.of(finding.withOccurrences(remaining));
    }

    List<ExceptionResult> audit() {
        return entries.stream().map(Entry::result).toList();
    }
}
