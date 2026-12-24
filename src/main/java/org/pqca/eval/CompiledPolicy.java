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
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;

/** Run one compiled policy across the inventory in component order. */
public final class CompiledPolicy {
    @Nonnull private final String name;
    @Nullable private final String version;
    @Nonnull private final Program program;

    CompiledPolicy(@Nonnull String name, @Nullable String version, @Nonnull Program program) {
        this.name = name;
        this.version = version;
        this.program = program;
    }

    @Nonnull
    public EvaluationResult evaluate(@Nonnull Path report) throws IOException {
        return evaluate(CbomReader.read(report));
    }

    @Nonnull
    EvaluationResult evaluate(@Nonnull CbomInventory inventory) throws IOException {
        // Collect findings locally so a failed component never publishes a partial evaluation.
        var findings = new ArrayList<Finding>();
        for (var component : inventory.components()) {
            try {
                var result = program.eval(CelEnvironment.bindingsFor(inventory, component));
                findings.addAll(CelFindingMapper.toFindings(result, component));
            } catch (CelEvaluationException | IllegalArgumentException error) {
                String policy = version == null ? name : name + "@" + version;
                throw new IOException(
                        "Policy "
                                + policy
                                + " on "
                                + component.name()
                                + " ("
                                + component.ref()
                                + "): "
                                + error.getMessage(),
                        error);
            }
        }

        return new EvaluationResult(name, version, findings);
    }
}
