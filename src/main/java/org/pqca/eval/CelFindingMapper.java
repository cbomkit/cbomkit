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

import dev.cel.common.types.CelType;
import dev.cel.common.types.ListType;
import dev.cel.common.types.MapType;
import dev.cel.common.types.OptionalType;
import jakarta.annotation.Nonnull;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/** Only a policy's decision comes from CEL. Identity and evidence come from the component. */
final class CelFindingMapper {
    private static final String EXPECTED_MAP = "Expected a CEL output map with rule and message";
    private static final Set<String> FIELDS = Set.of("rule", "severity", "result", "message");

    private CelFindingMapper() {}

    static void validateType(@Nonnull CelType type) {
        // A match can be absent, while aggregate returns a list of decisions.
        if (type instanceof ListType || type instanceof OptionalType) {
            type = type.parameters().getFirst();
        }

        // Dynamically typed expressions must be checked when they run.
        if (!(type instanceof MapType) && !type.kind().isDyn()) {
            throw new IllegalArgumentException(EXPECTED_MAP);
        }
    }

    @Nonnull
    static List<Finding> toFindings(
            @Nonnull Object result, @Nonnull CbomInventory.Component component) {
        // Preserve the order of aggregate outputs and skip unmatched components.
        Stream<?> outputs =
                switch (result) {
                    case List<?> aggregate -> aggregate.stream();
                    case Optional<?> match -> match.stream();
                    default -> Stream.of(result);
                };
        return outputs.map(output -> toFinding(output, component)).toList();
    }

    @Nonnull
    private static Finding toFinding(
            @Nonnull Object output, @Nonnull CbomInventory.Component component) {
        // Reject unexpected fields, including attempts to supply a component's identity.
        if (!(output instanceof Map<?, ?> fields)) {
            throw new IllegalArgumentException(EXPECTED_MAP);
        }
        for (var key : fields.keySet()) {
            if (!(key instanceof String field) || !FIELDS.contains(field)) {
                throw new IllegalArgumentException("Unknown finding field '" + key + "'");
            }
        }

        // A reference is required only when a policy actually matches.
        String rule = text(fields, "rule");
        String ref = component.ref();
        if (ref == null || ref.isBlank()) {
            throw new IllegalArgumentException(
                    "Rule '" + rule + "' matched a component without a bom-ref");
        }

        // Apply defaults only to omitted fields, never to invalid values.
        return new Finding(
                rule,
                fields.containsKey("severity") ? text(fields, "severity") : Finding.VIOLATION,
                fields.containsKey("result") ? text(fields, "result") : null,
                text(fields, "message"),
                ref,
                component.name(),
                component.occurrences());
    }

    @Nonnull
    private static String text(@Nonnull Map<?, ?> fields, @Nonnull String key) {
        if (!(fields.get(key) instanceof String value)) {
            throw new IllegalArgumentException(
                    "Expected a non-empty string for finding field '" + key + "'");
        }
        return value;
    }
}
