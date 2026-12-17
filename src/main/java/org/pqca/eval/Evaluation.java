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

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;

import java.util.List;

/** The complete result for one policy and one saved inventory. */
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonPropertyOrder({"policy", "version", "asOf", "passed", "findings", "exceptions"})
public record Evaluation(
        @Nonnull String policy,
        @Nullable String version,
        @Nullable String asOf,
        @Nonnull List<Finding> findings,
        @JsonInclude(JsonInclude.Include.NON_EMPTY) @Nonnull List<ExceptionResult> exceptions) {

    public record ExceptionResult(
            String rule,
            String selector,
            String value,
            String reason,
            String expires,
            String status,
            List<Finding> matches) {}

    public Evaluation {
        findings = List.copyOf(findings);
        exceptions = List.copyOf(exceptions);
    }

    @Nonnull
    static Evaluation of(
            @Nonnull String name,
            @Nonnull List<Finding> findings,
            @Nullable String asOf,
            List<ExceptionResult> exceptions) {
        // CEL policies have a name but no separate version field.
        int separator = name.lastIndexOf('@');
        if (separator > 0 && separator < name.length() - 1) {
            return new Evaluation(
                    name.substring(0, separator),
                    name.substring(separator + 1),
                    asOf,
                    findings,
                    exceptions);
        }
        return new Evaluation(name, null, asOf, findings, exceptions);
    }

    @JsonProperty("passed")
    public boolean passed() {
        return findings.stream().noneMatch(Finding::isViolation);
    }
}
