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

import org.cyclonedx.Version;
import org.cyclonedx.model.LifecycleChoice.Phase;
import org.pqca.files.IgnorePatterns;
import org.pqca.output.CbomWriter;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScanRequest.Confidence;
import org.pqca.scan.ScannerPlugin;
import org.pqca.scan.code.Language;

import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.Model.PositionalParamSpec;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.TypeConversionException;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.concurrent.Callable;

public final class ScanCommand implements Callable<Integer> {
    @Nonnull private final ScannerPlugin plugin;
    @Nonnull private final CommandLine command;

    @Nonnull
    public static CommandLine create() {
        var spec = CommandSpec.create().name("scan");
        spec.usageMessage().description("Scan one target and write a new CBOM.");

        var scan = new CommandLine(spec);
        for (ScannerPlugin plugin : ServiceLoader.load(ScannerPlugin.class)) {
            scan.addSubcommand(new ScanCommand(plugin).command);
        }

        return scan;
    }

    private ScanCommand(@Nonnull ScannerPlugin plugin) {
        this.plugin = plugin;
        var spec = CommandSpec.wrapWithoutInspection(this).name(plugin.commandName());
        spec.usageMessage().description(plugin.description());
        spec.addOption(
                OptionSpec.builder("-o", "--output")
                        .type(Path.class)
                        .required(true)
                        .paramLabel("FILE")
                        .description("Write the CycloneDX JSON CBOM to FILE.")
                        .build());
        spec.addOption(
                OptionSpec.builder("--spec-version")
                        .type(Version.class)
                        .converters(ScanCommand::specVersion)
                        .defaultValue(ScanRequest.DEFAULT_SPEC_VERSION.getVersionString())
                        .paramLabel("VERSION")
                        .description("CycloneDX version: 1.6 or 1.7 (default: ${DEFAULT-VALUE}).")
                        .build());
        spec.addOption(
                OptionSpec.builder("--ignore")
                        .type(List.class)
                        .auxiliaryTypes(String.class)
                        .paramLabel("PATTERN")
                        .description(
                                "Leave out the files and directories that match PATTERN. "
                                        + "Repeat to add patterns.")
                        .build());
        spec.addPositional(
                PositionalParamSpec.builder()
                        .index("0")
                        .type(String.class)
                        .required(true)
                        .paramLabel(plugin.targetLabel())
                        .build());
        if (plugin.acceptsPhase()) {
            spec.addOption(
                    OptionSpec.builder("--phase")
                            .type(Phase.class)
                            .converters(ScanCommand::phase)
                            .paramLabel("PHASE")
                            .description(
                                    "Set the CycloneDX lifecycle phase: design, pre-build, build, "
                                            + "post-build, operations, discovery or decommission. "
                                            + "Omitted by default.")
                            .build());
        }
        if (plugin.reportsCredentials()) {
            spec.addOption(
                    OptionSpec.builder("--confidence")
                            .type(Confidence.class)
                            .converters(ScanCommand::confidence)
                            .defaultValue(Confidence.DEFAULT.name().toLowerCase(Locale.ROOT))
                            .paramLabel("LEVEL")
                            .description(
                                    "Report the credentials found in files that are rated at least LEVEL: "
                                            + "low, medium or high (default: ${DEFAULT-VALUE}).")
                            .build());
        }
        if (plugin.reportsCertificates()) {
            spec.addOption(
                    OptionSpec.builder("--ccadb")
                            .type(Path.class)
                            .paramLabel("FILE")
                            .description("Use a local CCADB snapshot (.json.gz) instead of the bundled one.")
                            .build());
            spec.addOption(
                    OptionSpec.builder("--trust-store")
                            .type(List.class)
                            .auxiliaryTypes(String.class)
                            .converters(ScanCommand::trustStorePath)
                            .paramLabel("PATH")
                            .description(
                                    "Treat a certificate file or directory inside the scan root as a trust store. "
                                            + "Repeat to add paths.")
                            .build());
        }
        if (plugin.acceptsLanguages()) {
            spec.addOption(
                    OptionSpec.builder("--language")
                            .type(Set.class)
                            .auxiliaryTypes(Language.class)
                            .converters(ScanCommand::language)
                            .completionCandidates(languageNames())
                            .paramLabel("LANGUAGE")
                            .description(
                                    "Select a language: ${COMPLETION-CANDIDATES} (default: all). "
                                            + "Repeat to add languages.")
                            .build());
        }
        command = new CommandLine(spec);
    }

    @Override
    public Integer call() throws Exception {
        return LOG.withWriter(command.getErr(), this::scan);
    }

    private int scan() throws Exception {
        var args = command.getParseResult();
        try {
            ScanRequest request =
                    new ScanRequest(
                            args.matchedPositionalValue(0, null),
                            args.matchedOptionValue("--output", null),
                            IgnorePatterns.of(args.matchedOptionValue("--ignore", List.of())),
                            args.matchedOptionValue("--spec-version", ScanRequest.DEFAULT_SPEC_VERSION),
                            args.matchedOptionValue("--phase", null),
                            args.matchedOptionValue("--confidence", Confidence.DEFAULT),
                            args.matchedOptionValue("--language", Set.of()),
                            args.matchedOptionValue("--ccadb", null),
                            args.matchedOptionValue("--trust-store", List.of()));

            CbomWriter.write(plugin.scan(request), request.output(), request.specVersion());

            LOG.info("Wrote CBOM to {}", request.output());

            return CommandLine.ExitCode.OK;
        } catch (IgnorePatterns.InvalidPatternException invalid) {
            throw new ParameterException(command, invalid.getMessage());
        }
    }

    @Nonnull
    private static String trustStorePath(@Nonnull String value) {
        // Use the target's slash-separated namespace, including on Windows and for OCI images.
        List<String> parts = new ArrayList<>();
        for (String part : value.split("/")) {
            if (part.equals("..")) {
                throw new TypeConversionException("--trust-store paths cannot contain '..'");
            }
            if (!part.isEmpty() && !part.equals(".")) {
                parts.add(part);
            }
        }
        String path = String.join("/", parts);
        if (path.isBlank()) {
            throw new TypeConversionException("Expected a file or directory under the scan root");
        }
        return path;
    }

    @Nonnull
    private static List<String> languageNames() {
        return Language.bundled().stream().map(Language::optionName).toList();
    }

    @Nonnull
    private static Language language(@Nonnull String value) {
        for (Language language : Language.bundled()) {
            if (language.optionName().equals(value)) {
                return language;
            }
        }
        throw new TypeConversionException(
                "Language '" + value + "' is unavailable. Bundled languages: "
                        + String.join(", ", languageNames()));
    }

    @Nonnull
    private static Phase phase(@Nonnull String value) {
        try {
            return Phase.fromString(value);
        } catch (IllegalArgumentException invalid) {
            throw new TypeConversionException("Unknown CycloneDX lifecycle phase '" + value + "'");
        }
    }

    @Nonnull
    private static Confidence confidence(@Nonnull String value) {
        return switch (value) {
            case "low" -> Confidence.LOW;
            case "medium" -> Confidence.MEDIUM;
            case "high" -> Confidence.HIGH;
            default -> throw new TypeConversionException("Expected low, medium or high");
        };
    }

    @Nonnull
    private static Version specVersion(@Nonnull String value) {
        return switch (value) {
            case "1.6" -> Version.VERSION_16;
            case "1.7" -> Version.VERSION_17;
            default -> throw new TypeConversionException("Expected CycloneDX version 1.6 or 1.7");
        };
    }
}
