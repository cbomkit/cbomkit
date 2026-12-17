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

import dev.cel.runtime.CelEvaluationException;
import dev.cel.runtime.CelRuntime.Program;

import java.io.IOException;
import java.nio.file.Path;
import java.time.DateTimeException;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Evaluate one policy in document order and apply approvals to its findings. */
public final class PolicyEvaluator {
    @Nonnull private final String name;
    @Nonnull private final Check check;
    private final boolean dated;

    @FunctionalInterface
    interface Check {
        List<Finding> evaluate(CbomContext context, CbomContext.Component component, LocalDate asOf)
                throws CelEvaluationException;
    }

    PolicyEvaluator(String name, Check check, boolean dated) {
        this.name = name;
        this.check = check;
        this.dated = dated;
    }

    static PolicyEvaluator cel(String name, Program program) {
        return new PolicyEvaluator(
                name,
                (context, component, asOf) -> {
                    var result = program.eval(context.bindings(component, asOf));
                    return outputs(result).stream()
                            .map(output -> Finding.from(output, component))
                            .toList();
                },
                false);
    }

    @Nonnull
    public Evaluation evaluate(@Nonnull Path report) throws IOException {
        return evaluate(report, null, null);
    }

    @Nonnull
    public Evaluation evaluate(
            @Nonnull Path report, @Nullable LocalDate date, @Nullable Path exceptions)
            throws IOException {
        LocalDate asOf = date == null ? LocalDate.now(ZoneOffset.UTC) : date;
        var approvals = PolicyExceptions.read(exceptions, asOf);
        CbomContext context = CbomContext.read(report);
        var findings = new ArrayList<Finding>();
        for (var component : context.components()) {
            try {
                for (var finding : check.evaluate(context, component, asOf)) {
                    approvals.apply(finding, component, context.crypto).ifPresent(findings::add);
                }
            } catch (CelEvaluationException | IllegalArgumentException | DateTimeException error) {
                throw new IOException(
                        "Policy "
                                + name
                                + " on "
                                + component.name()
                                + " ("
                                + component.ref()
                                + "): "
                                + error.getMessage(),
                        error);
            }
        }
        boolean includeDate = dated || date != null || exceptions != null;
        return Evaluation.of(
                name, findings, includeDate ? asOf.toString() : null, approvals.audit());
    }

    @Nonnull
    private static List<?> outputs(@Nonnull Object result) {
        return switch (result) {
            case List<?> aggregate -> aggregate;
            case Optional<?> match -> match.stream().toList();
            default -> List.of(result);
        };
    }
}
