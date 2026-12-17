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

import static org.pqca.eval.PolicyYaml.*;

import jakarta.annotation.Nullable;

import com.fasterxml.jackson.databind.JsonNode;

import org.pqca.eval.Evaluation.ExceptionResult;
import org.pqca.files.Glob;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Per-evaluation audit. Every exception sees the original finding, including overlapping approvals.
 */
final class PolicyExceptions {
    private static final List<String> SELECTORS =
            List.of("certificateSha256", "publicKeySha256", "path");
    private final List<Entry> entries = new ArrayList<>();

    static PolicyExceptions read(@Nullable Path file, LocalDate asOf) throws IOException {
        var approvals = new PolicyExceptions();
        if (file == null) {
            return approvals;
        }
        try {
            var root = PolicyYaml.read(Files.readString(file));
            fields(root, Set.of("exceptions"));
            if (!root.path("exceptions").isArray()) {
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
            fields(node, Set.of("rule", "reason", "expires", selector));
            String value = selector.equals("path") ? path(node) : text(node, selector);
            if (!selector.equals("path") && !value.matches("[0-9a-fA-F]{64}")) {
                throw new IllegalArgumentException(selector + " must contain 64 hex digits");
            }
            var expires = date(node, "expires");
            return new Entry(
                    text(node, "rule"),
                    selector,
                    value,
                    text(node, "reason"),
                    expires,
                    !asOf.isBefore(expires),
                    new ArrayList<>());
        }

        @Nullable
        Finding match(Finding finding, CbomContext.Component component, CryptoInventory inventory) {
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
                case "certificateSha256" -> {
                    var cert = inventory.certificate(component);
                    yield cert != null && cert.matchesFingerprint(value) ? finding : null;
                }
                case "publicKeySha256" -> {
                    var key = inventory.key(component);
                    yield key != null && value.equalsIgnoreCase(key.publicKeySha256())
                            ? finding
                            : null;
                }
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

    Optional<Finding> apply(
            Finding finding, CbomContext.Component component, CryptoInventory inventory) {
        if (entries.isEmpty()) {
            return Optional.of(finding);
        }
        var accepted = new HashSet<Map<String, Object>>();
        boolean suppressed = false;
        for (var entry : entries) {
            if (!entry.rule.equals(finding.rule())) {
                continue;
            }
            var match = entry.match(finding, component, inventory);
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
