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
import jakarta.annotation.Nonnull;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;

/** Declare each policy input alongside the value supplied for the current component. */
final class CelEnvironment {
    private record Input(
            @Nonnull String name,
            @Nonnull CelType type,
            @Nonnull BiFunction<CbomInventory, CbomInventory.Component, Object> value) {}

    private static final MapType OBJECT = MapType.create(SimpleType.STRING, SimpleType.DYN);
    private static final List<Input> INPUTS =
            List.of(
                    new Input("bom", OBJECT, (inventory, component) -> inventory.bom()),
                    new Input("component", OBJECT, (inventory, component) -> component.fields()),
                    new Input(
                            "byRef",
                            MapType.create(SimpleType.STRING, OBJECT),
                            (inventory, component) -> inventory.componentsByRef()),
                    new Input(
                            "dependsOn",
                            ListType.create(SimpleType.STRING),
                            CbomInventory::directDependenciesOf));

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
        for (var input : INPUTS) {
            builder.addVar(input.name(), input.type());
        }
        return builder.build();
    }

    @Nonnull
    static Map<String, Object> bindingsFor(
            @Nonnull CbomInventory inventory, @Nonnull CbomInventory.Component component) {
        var bindings = HashMap.<String, Object>newHashMap(INPUTS.size());
        for (var input : INPUTS) {
            bindings.put(input.name(), input.value().apply(inventory, component));
        }
        return bindings;
    }
}
