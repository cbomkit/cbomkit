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

import dev.cel.bundle.Cel;
import dev.cel.bundle.CelFactory;
import dev.cel.common.CelOptions;
import dev.cel.common.types.CelType;
import dev.cel.common.types.ListType;
import dev.cel.common.types.MapType;
import dev.cel.common.types.SimpleType;
import dev.cel.extensions.CelExtensions;
import dev.cel.parser.CelStandardMacro;
import dev.cel.runtime.CelVariableResolver;
import jakarta.annotation.Nonnull;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.BiFunction;

/** Declare each policy input alongside the value supplied for the current component. */
final class CelEnvironment {
    private record Input(
            @Nonnull CelType type,
            @Nonnull BiFunction<CbomInventory, CbomInventory.Component, Object> value) {}

    private static final MapType OBJECT = MapType.create(SimpleType.STRING, SimpleType.DYN);
    private static final Map<String, Input> INPUTS =
            Map.of(
                    "bom",
                    new Input(OBJECT, (inventory, component) -> inventory.bom()),
                    "component",
                    new Input(OBJECT, (inventory, component) -> component.fields()),
                    "byRef",
                    new Input(
                            MapType.create(SimpleType.STRING, OBJECT),
                            (inventory, component) -> inventory.componentsByRef()),
                    "dependsOn",
                    new Input(
                            ListType.create(SimpleType.STRING),
                            CbomInventory::directDependenciesOf),
                    "chains",
                    new Input(ListType.create(OBJECT), CbomInventory::chainsOf));

    private CelEnvironment() {}

    @Nonnull
    static Cel create() {
        // Enable the same optional syntax and libraries at compile time and at runtime.
        var builder =
                CelFactory.plannerCelBuilder()
                        .setStandardMacros(CelStandardMacro.STANDARD_MACROS)
                        .setOptions(
                                CelOptions.current()
                                        .enableOptionalSyntax(true)
                                        .comprehensionMaxIterations(100_000)
                                        .maxRegexProgramSize(10_000)
                                        .build())
                        .addCompilerLibraries(CelExtensions.optional())
                        .addRuntimeLibraries(CelExtensions.optional());

        // Register every input before compiling the policy.
        INPUTS.forEach((name, input) -> builder.addVar(name, input.type()));
        return builder.build();
    }

    @Nonnull
    static CelVariableResolver bindingsFor(
            @Nonnull CbomInventory inventory, @Nonnull CbomInventory.Component component) {
        // Walk issuer paths at most once per component, and only if the policy reads chains.
        var bindings = HashMap.<String, Object>newHashMap(INPUTS.size());
        return name -> {
            var input = INPUTS.get(name);
            if (input == null) {
                return Optional.empty();
            }
            return Optional.of(
                    bindings.computeIfAbsent(
                            name, ignored -> input.value().apply(inventory, component)));
        };
    }
}
