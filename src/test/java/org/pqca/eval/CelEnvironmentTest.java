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

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class CelEnvironmentTest {
    @Test
    void declaredInputsResolveDirectDependenciesForEachComponent() throws Exception {
        // Split the subject's dependencies across edges and leave one component without a ref.
        var subject = Map.of("name", "App", "bom-ref", "app");
        var libraries =
                List.of(
                        Map.of("name", "Library", "bom-ref", "lib"),
                        Map.of("name", "Key", "bom-ref", "key"),
                        Map.of("name", "Other"));
        var edges =
                List.of(
                        Map.of("ref", "app", "dependsOn", List.of("lib")),
                        Map.of("ref", "app", "dependsOn", List.of("key")),
                        Map.of("ref", "lib", "dependsOn", List.of("key")));
        var inventory =
                new CbomInventory(
                        Map.of(
                                "metadata", Map.of("component", subject),
                                "components", libraries,
                                "dependencies", edges));

        // Non-certificate components have no issuer chains, regardless of their dependencies.
        var cel = CelEnvironment.create();
        var expression =
                cel.compile(
                        """
                        chains.size() == 0
                          ? [bom.metadata.component.name, component.name] + dependsOn.map(ref, byRef[ref].name)
                          : []
                        """);
        var program = cel.createProgram(expression.getAst());

        // Each component sees its own direct dependencies in report order.
        var components = inventory.components();
        assertEquals(
                List.of("App", "App", "Library", "Key"),
                program.eval(CelEnvironment.bindingsFor(inventory, components.getFirst())));
        assertEquals(
                List.of("App", "Library", "Key"),
                program.eval(CelEnvironment.bindingsFor(inventory, components.get(1))));
        assertEquals(
                List.of("App", "Other"),
                program.eval(CelEnvironment.bindingsFor(inventory, components.getLast())));
    }
}
