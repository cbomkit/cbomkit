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
package org.pqca.command;

import static org.pqca.CliLogger.LOG;

import jakarta.annotation.Nonnull;
import java.util.ServiceLoader;
import java.util.concurrent.Callable;
import org.pqca.files.IgnorePatterns;
import org.pqca.output.CbomWriter;
import org.pqca.scan.ScanOptions;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.PositionalParamSpec;
import picocli.CommandLine.ParameterException;

public final class ScanCommand implements Callable<Integer> {
    @Nonnull private final ScannerPlugin plugin;
    @Nonnull private final CommandLine command;

    @Nonnull
    public static CommandLine create() {
        // The parent groups the available scanners and has no target of its own.
        var spec = CommandSpec.create().name("scan");
        spec.usageMessage().description("Scan one target and write a new CBOM.");
        var scan = new CommandLine(spec);

        // Give every provider a separate command and option bindings.
        for (ScannerPlugin plugin : ServiceLoader.load(ScannerPlugin.class)) {
            scan.addSubcommand(new ScanCommand(plugin).command);
        }

        return scan;
    }

    private ScanCommand(@Nonnull ScannerPlugin plugin) {
        // Use the provider's metadata for this target's help and usage errors.
        this.plugin = plugin;
        var spec = CommandSpec.wrapWithoutInspection(this).name(plugin.commandName());
        spec.usageMessage().description(plugin.description());

        // Let the plugin override defaults before Picocli builds the shared options.
        var options = new ScanOptions();
        plugin.configure(options);
        options.addTo(spec);

        // Every scan requires exactly one target.
        spec.addPositional(
                PositionalParamSpec.builder()
                        .index("0")
                        .type(String.class)
                        .required(true)
                        .paramLabel(plugin.targetLabel())
                        .build());
        command = new CommandLine(spec);
    }

    @Override
    public Integer call() throws Exception {
        return LOG.withWriter(command.getErr(), this::scan);
    }

    private int scan() throws Exception {
        try {
            // Read the resolved values, including defaults for options the caller omitted.
            var spec = command.getCommandSpec();
            ScanRequest request =
                    new ScanRequest(
                            spec.positionalParameters().getFirst().getValue(),
                            spec.findOption("--output").getValue(),
                            IgnorePatterns.of(spec.findOption("--ignore").getValue()),
                            spec.findOption("--spec-version").getValue(),
                            spec.findOption("--phase").getValue());

            // Publish only after the scanner returns a complete report.
            var report = plugin.scan(request);
            CbomWriter.write(report, request.output(), request.specVersion());

            LOG.info("Wrote CBOM to {}", request.output());
            return CommandLine.ExitCode.OK;
        } catch (IgnorePatterns.InvalidPatternException invalid) {
            throw new ParameterException(command, invalid.getMessage());
        }
    }
}
