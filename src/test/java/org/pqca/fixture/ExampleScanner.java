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
package org.pqca.fixture;

import jakarta.annotation.Nonnull;

import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;

public final class ExampleScanner implements ScannerPlugin {
    @Override
    @Nonnull
    public String commandName() {
        return "example";
    }

    @Override
    @Nonnull
    public String description() {
        return "Scan an example target.";
    }

    @Override
    @Nonnull
    public String targetLabel() {
        return "EXAMPLE";
    }

    @Override
    @Nonnull
    public Bom scan(@Nonnull ScanRequest request) {
        // Echo the target as a component so the test can identify which provider ran.
        Component component = new Component();
        component.setType(Component.Type.FILE);
        component.setName(request.target());

        Bom bom = new Bom();
        bom.addComponent(component);
        return bom;
    }
}
