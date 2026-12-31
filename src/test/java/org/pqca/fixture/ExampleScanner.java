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

import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.INode;
import com.ibm.output.cyclondx.CBOMOptions;
import jakarta.annotation.Nonnull;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.pqca.scan.ScanMetadata;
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
                    .description("Prepend TEXT to the example rule name.")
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
    public String targetPlaceholder() {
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
    public ScanMetadata scan(
            @Nonnull ScanRequest request, @Nonnull Consumer<List<INode>> findings) {
        // The example treats the target as a single file.
        if (request.ignorePatterns().ignoresFile(request.target())) {
            return ScanMetadata.EMPTY;
        }

        // Report the matching rule and its location without including a credential value.
        String label = prefix.getValue();
        findings.accept(List.of(new Credential(label + "token", request.target(), 1)));
        return new ScanMetadata(
                Map.of("example:rulesVersion", "1"),
                List.of(new CBOMOptions.Tool("Example Scanner", "Example", "2.0")),
                null);
    }
}
