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

import dev.cel.runtime.CelEvaluationException;
import dev.cel.runtime.CelRuntime.Program;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Run the same CEL program for every component and attach evidence to its outputs. */
public final class PolicyEvaluator {
    @Nonnull private final String name;
    @Nonnull private final Program program;

    PolicyEvaluator(@Nonnull String name, @Nonnull Program program) {
        this.name = name;
        this.program = program;
    }

    @Nonnull
    public Evaluation evaluate(@Nonnull Path report) throws IOException {
        // Read and validate the report once for all components.
        CbomContext context = CbomContext.read(report);
        var findings = new ArrayList<Finding>();

        // Evaluate each component with its own bindings and collect all matching outputs.
        for (var component : context.components()) {
            try {
                var result = program.eval(context.bindings(component));
                for (var output : outputs(result)) {
                    findings.add(Finding.from(output, component));
                }
            } catch (CelEvaluationException | IllegalArgumentException error) {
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

        return Evaluation.of(name, findings);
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
