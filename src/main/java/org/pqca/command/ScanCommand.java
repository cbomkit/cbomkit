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
import jakarta.annotation.Nullable;
import java.nio.file.Path;
import java.util.ServiceLoader;
import java.util.concurrent.Callable;
import org.cyclonedx.model.LifecycleChoice.Phase;
import org.pqca.files.ignore.IgnorePatterns;
import org.pqca.output.CbomBuilder;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.ScanOptions;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.pqca.scan.file.CoverageReporter;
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
        final CommandSpec spec = CommandSpec.create().name("scan");
        spec.usageMessage().description("Scan one target and write a new CBOM.");
        final var scan = new CommandLine(spec);

        // Give every provider a separate command and option bindings.
        for (ScannerPlugin plugin : ServiceLoader.load(ScannerPlugin.class)) {
            scan.addSubcommand(new ScanCommand(plugin).command);
        }

        return scan;
    }

    private ScanCommand(@Nonnull ScannerPlugin plugin) {
        // Use the provider's metadata for this target's help and usage errors.
        this.plugin = plugin;
        final CommandSpec spec = CommandSpec.wrapWithoutInspection(this).name(plugin.commandName());
        spec.usageMessage().description(plugin.description());

        // Let the plugin override defaults before Picocli builds the shared options.
        final var options = new ScanOptions();
        @Nullable final Phase phase = plugin.defaultPhase();
        if (phase != null) {
            options.phase().defaultValue(phase.getPhaseName());
        }
        plugin.configure(options);
        options.addTo(spec);

        // Every scan requires exactly one target.
        spec.addPositional(
                PositionalParamSpec.builder()
                        .index("0")
                        .type(String.class)
                        .required(true)
                        .paramLabel(plugin.targetPlaceholder())
                        .build());
        command = new CommandLine(spec);
    }

    @Override
    public Integer call() throws Exception {
        return LOG.withWriter(command.getErr(), this::scan);
    }

    private int scan() throws Exception {
        try {
            // Exclude the previous report from local scans alongside the user's ignore patterns.
            final CommandSpec spec = command.getCommandSpec();
            final String target = spec.positionalParameters().getFirst().getValue();
            final Path output = spec.findOption("--output").getValue();
            final IgnorePatterns patterns =
                    IgnorePatterns.of(spec.findOption("--ignore").getValue());

            // Scanners that omit the coverage options use the same defaults.
            final var args = command.getParseResult();
            final boolean showSkipped = args.matchedOptionValue("--show-skipped", false);
            final boolean failOnPartial = args.matchedOptionValue("--fail-on-partial", false);

            // Stream skipped paths in traversal order without retaining them in the result.
            final var reporter = new CoverageReporter(showSkipped);
            final var request = new ScanRequest(target, patterns, output, reporter::skipped);

            // Configure the report before the scanner sends its first batch of findings.
            final var builder =
                    new CbomBuilder(spec.findOption("--spec-version").getValue())
                            .phase(spec.findOption("--phase").getValue());
            final ScanMetadata metadata = plugin.scan(request, builder::add);

            // Only file scanners supply coverage. Check it before replacing an existing report.
            if (metadata.coverage() != null) {
                reporter.report(metadata.coverage(), failOnPartial);
            }

            // Coverage is a CLI diagnostic and stays out of the CBOM properties.
            builder.tools(metadata.tools()).properties(metadata.properties()).write(output);
            LOG.info("Wrote CBOM to {}", output.toAbsolutePath().normalize());
            return CommandLine.ExitCode.OK;
        } catch (IgnorePatterns.InvalidPatternException invalid) {
            throw new ParameterException(command, invalid.getMessage());
        }
    }
}
