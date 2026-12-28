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
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ServiceLoader;
import java.util.concurrent.Callable;
import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.model.LifecycleChoice.Phase;
import org.pqca.CliLogger;
import org.pqca.files.IgnorePatterns;
import org.pqca.output.CbomBuilder;
import org.pqca.scan.ScanMetadata;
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
        final CommandSpec spec = CommandSpec.create().name("scan");
        spec.usageMessage().description("Scan one target and write a new CBOM.");
        final var scan = new CommandLine(spec);

        // Give every provider a separate command and option bindings.
        for (ScannerPlugin plugin : ServiceLoader.load(ScannerPlugin.class)) {
            scan.addSubcommand(create(plugin));
        }

        return scan;
    }

    @Nonnull
    static CommandLine create(@Nonnull ScannerPlugin plugin) {
        return new ScanCommand(plugin).command;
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
            final var request = new ScanRequest(target, patterns, output);

            // Configure the report before the scanner sends its first batch of findings.
            final var builder =
                    new CbomBuilder(spec.findOption("--spec-version").getValue())
                            .phase(spec.findOption("--phase").getValue());
            final ScanMetadata metadata = plugin.scan(request, builder::add);

            // Publish only after the scanner has supplied all findings and metadata.
            publish(builder.tools(metadata.tools()).properties(metadata.properties()), output);
            LOG.info(
                    "Wrote CBOM to {}",
                    CliLogger.escape(output.toAbsolutePath().normalize().toString()));
            return CommandLine.ExitCode.OK;
        } catch (IgnorePatterns.InvalidPatternException invalid) {
            throw new ParameterException(command, invalid.getMessage());
        }
    }

    private static void publish(@Nonnull CbomBuilder report, @Nonnull Path output)
            throws IOException {
        try {
            report.write(output);
        } catch (IOException | GeneratorException failure) {
            throw new IOException(reportError(output, failure));
        }
    }

    /** Name the report and a safe cause. Library messages can contain temporary paths. */
    @Nonnull
    static String reportError(@Nonnull Path output, @Nonnull Exception failure) {
        String cause = "";
        for (Throwable error = failure;
                error != null && cause.isEmpty();
                error = error.getCause()) {
            cause = CliLogger.storageCause(error);
        }
        if (cause.isEmpty() && Files.isDirectory(output, LinkOption.NOFOLLOW_LINKS)) {
            cause = "is a directory";
        }
        return CliLogger.escape(output.toString())
                + ": cannot write report"
                + (cause.isEmpty() ? "" : " (" + cause + ")");
    }
}
