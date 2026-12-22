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

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/** The policy supplies the decision; the inventory supplies the identity and evidence. */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record Finding(
        @Nonnull String rule,
        @Nonnull String severity,
        @Nullable String result,
        @Nonnull String message,
        @JsonProperty("bom-ref") @Nonnull String ref,
        @Nonnull String name,
        @Nonnull List<Map<String, Object>> occurrences) {
    static final String VIOLATION = "violation";
    private static final Set<String> SEVERITIES = Set.of(VIOLATION, "warning", "info");

    public Finding {
        // Enforce the same invariants for every caller of the public constructor.
        requireText("rule", rule);
        requireSeverity(rule, severity);
        if (result != null) {
            requireText("result", result);
        }
        requireText("message", message);
        requireText("bom-ref", ref);
        Objects.requireNonNull(name, "name");

        // Snapshot the scalar occurrence fields in report order, even for shared evidence.
        occurrences =
                occurrences.stream()
                        .map(occurrence ->
                                Collections.unmodifiableMap(new LinkedHashMap<>(occurrence)))
                        .toList();
    }

    private static void requireText(@Nonnull String key, @Nullable String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(
                    "Expected a non-empty string for finding field '" + key + "'");
        }
    }

    private static void requireSeverity(@Nonnull String rule, @Nullable String severity) {
        if (severity == null || !SEVERITIES.contains(severity)) {
            throw new IllegalArgumentException(
                    rule + ".severity must be violation, warning or info");
        }
    }

    boolean isViolation() {
        return severity.equals(VIOLATION);
    }
}
