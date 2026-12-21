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
import java.util.List;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.LifecycleChoice;
import org.cyclonedx.model.Lifecycles;
import org.cyclonedx.model.Metadata;
import org.pqca.scan.ScanOptions;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import picocli.CommandLine.Model.OptionSpec;

public final class ExampleScanner implements ScannerPlugin {
    @Nonnull
    private final OptionSpec prefix =
            OptionSpec.builder("--prefix")
                    .type(String.class)
                    .defaultValue("example:")
                    .paramLabel("TEXT")
                    .description("Prepend TEXT to the component name.")
                    .build();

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
    public void configure(@Nonnull ScanOptions options) {
        // These defaults apply only to the example command.
        options.output().defaultValue("reports/example.json");
        options.specVersion().defaultValue("1.6");
        options.phase().defaultValue("discovery");
        options.ignore().defaultValue("*.bak");

        // The plugin owns the extra option and reads it when scanning.
        options.addOption(prefix);
    }

    @Override
    @Nonnull
    public Bom scan(@Nonnull ScanRequest request) {
        // Report the phase resolved by the CLI.
        Bom bom = new Bom();
        if (request.phase() != null) {
            var choice = new LifecycleChoice();
            choice.setPhase(request.phase());
            var lifecycles = new Lifecycles();
            lifecycles.setLifecycleChoice(List.of(choice));
            var metadata = new Metadata();
            metadata.setLifecycles(lifecycles);
            bom.setMetadata(metadata);
        }

        // Echo the target with the plugin's prefix unless it was excluded.
        if (!request.ignore().ignoresFile(request.target())) {
            String label = prefix.getValue();
            Component component = new Component();
            component.setType(Component.Type.FILE);
            component.setName(label + request.target());
            bom.addComponent(component);
        }

        return bom;
    }
}
