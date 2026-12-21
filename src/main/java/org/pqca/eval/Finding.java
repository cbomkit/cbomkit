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
import java.util.List;
import java.util.Map;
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
    private static final String VIOLATION = "violation";
    private static final Set<String> FIELDS = Set.of("rule", "severity", "result", "message");
    private static final Set<String> SEVERITIES = Set.of(VIOLATION, "warning", "info");

    boolean isViolation() {
        return severity.equals(VIOLATION);
    }

    @Nonnull
    static Finding from(@Nonnull Object output, @Nonnull CbomContext.Component component) {
        // Reject unexpected output fields before interpreting their values.
        if (!(output instanceof Map<?, ?> fields)) {
            throw new IllegalArgumentException("Expected a CEL output map with rule and message");
        }
        for (var key : fields.keySet()) {
            if (!FIELDS.contains(key)) {
                throw new IllegalArgumentException("Unknown finding field '" + key + "'");
            }
        }

        // Treat findings without an explicit severity as violations.
        String rule = text(fields, "rule");
        String severity = fields.containsKey("severity") ? text(fields, "severity") : VIOLATION;
        if (!SEVERITIES.contains(severity)) {
            throw new IllegalArgumentException(
                    rule + ".severity must be violation, warning or info");
        }

        // Tie each finding to the component that produced it.
        String ref = component.ref();
        if (ref == null || ref.isBlank()) {
            throw new IllegalArgumentException(
                    "Rule '" + rule + "' matched a component without a bom-ref");
        }

        return new Finding(
                rule,
                severity,
                fields.containsKey("result") ? text(fields, "result") : null,
                text(fields, "message"),
                ref,
                component.name(),
                component.occurrences());
    }

    @Nonnull
    private static String text(@Nonnull Map<?, ?> fields, @Nonnull String key) {
        if (!(fields.get(key) instanceof String value) || value.isBlank()) {
            throw new IllegalArgumentException(
                    "Expected a non-empty string for finding field '" + key + "'");
        }
        return value;
    }
}
