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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.cyclonedx.Version;
import org.cyclonedx.model.LifecycleChoice.Phase;
import org.pqca.detect.jar.JarInventory;
import org.pqca.files.IgnorePatterns;
import org.pqca.output.CbomWriter;
import org.pqca.output.InputBom;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScanRequest.Confidence;
import org.pqca.scan.ScannerPlugin;
import org.pqca.scan.code.Language;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;
import picocli.CommandLine.TypeConversionException;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.ServiceLoader;
import java.util.concurrent.Callable;

@Command(name = "scan", description = "Scan one target and write a new CBOM.")
public final class ScanCommand {
    private ScanCommand() {}

    @Nonnull
    public static CommandLine create() {
        @SuppressWarnings("InstantiationOfUtilityClass") // Picocli reads @Command from this instance.
        var scan = new CommandLine(new ScanCommand());
        for (ScannerPlugin plugin : ServiceLoader.load(ScannerPlugin.class)) {
            scan.addSubcommand(plugin.commandName(), new ScanTarget(plugin).commandLine());
        }
        return scan.registerConverter(Version.class, ScanCommand::specVersion)
                .registerConverter(Phase.class, ScanCommand::phase)
                .registerConverter(Confidence.class, ScanCommand::confidence)
                .registerConverter(Language.class, ScanCommand::language)
                .setDefaultValueProvider(
                        arg -> {
                            if (arg.type() == Version.class) {
                                return ScanRequest.DEFAULT_SPEC_VERSION.getVersionString();
                            }
                            if (arg.type() == Confidence.class) {
                                return Confidence.DEFAULT.name().toLowerCase(Locale.ROOT);
                            }
                            return null;
                        });
    }

    @Command
    private static final class ScanTarget implements Callable<Integer> {
        @Nonnull private final ScannerPlugin plugin;
        @Nonnull private final BomOption bom = new BomOption();
        @Nonnull private final LifecycleOption lifecycle = new LifecycleOption();
        @Nonnull private final ConfidenceOption confidence = new ConfidenceOption();
        @Nonnull private final CertificateOptions certificates = new CertificateOptions();
        @Nonnull private final LanguageOption languages = new LanguageOption();

        // Picocli injects the command spec, arguments and options reflectively.
        @SuppressWarnings("unused")
        @Spec private CommandSpec spec;

        @SuppressWarnings("unused")
        @Parameters(index = "0")
        private String target;

        @SuppressWarnings("unused")
        @Option(
                names = {"-o", "--output"},
                required = true,
                paramLabel = "FILE",
                description = "Write the CycloneDX JSON CBOM to FILE.")
        private Path output;

        @SuppressWarnings("unused")
        @Option(
                names = "--spec-version",
                paramLabel = "VERSION",
                description = "CycloneDX version: 1.6 or 1.7 (default: ${DEFAULT-VALUE}).")
        private Version specVersion;

        @SuppressWarnings("FieldMayBeFinal")
        @Option(
                names = "--ignore",
                paramLabel = "PATTERN",
                description =
                        "Leave out the files and directories that match PATTERN. "
                                + "Repeat to add patterns.")
        private List<String> ignore = new ArrayList<>();

        ScanTarget(@Nonnull ScannerPlugin plugin) {
            this.plugin = plugin;
        }

        @Nonnull
        CommandLine commandLine() {
            var command = new CommandLine(this);
            // Only the provider knows the target label and description at discovery time.
            spec.usageMessage().description(plugin.description());
            var parameter = spec.positionalParameters().getFirst();
            spec.remove(parameter)
                    .addPositional(parameter.toBuilder().paramLabel(plugin.targetLabel()).build());
            if (plugin.commandName().equals("dir") || plugin.commandName().equals("image")) {
                command.addMixin("bom", bom);
            }
            if (plugin.acceptsPhase()) {
                command.addMixin("lifecycle", lifecycle);
            }
            if (plugin.reportsCredentials()) {
                command.addMixin("confidence", confidence);
            }
            if (plugin.reportsCertificates()) {
                command.addMixin("certificates", certificates);
            }
            if (plugin.acceptsLanguages()) {
                command.addMixin("languages", languages);
            }
            return command;
        }

        @Override
        public Integer call() throws Exception {
            try {
                InputBom input = null;
                if (bom.file != null) {
                    input = InputBom.read(bom.file, output);
                    if (spec.commandLine().getParseResult().hasMatchedOption("--spec-version")
                            && specVersion != input.version()) {
                        throw new ParameterException(spec.commandLine(),
                                "--spec-version must match the input BOM (" + input.version().getVersionString() + ")");
                    }
                    specVersion = input.version();
                }
                if (bom.identifyJars && input == null) {
                    throw new ParameterException(spec.commandLine(), "--identify-jars requires --bom");
                }
                JarInventory jars = bom.identifyJars ? new JarInventory(input.document()) : null;
                ScanRequest request =
                        new ScanRequest(
                                target,
                                output,
                                IgnorePatterns.of(ignore),
                                specVersion,
                                lifecycle.phase,
                                confidence.level,
                                languages.selected,
                                certificates.ccadb,
                                certificates.trustStores,
                                input == null ? null : input.path(),
                                jars);
                var report = plugin.scan(request);
                if (jars != null) {
                    jars.appendTo(input.document());
                }
                CbomWriter.write(report, request.output(), specVersion, input);
                spec.commandLine().getErr().println("Wrote CBOM to " + request.output());
                return CommandLine.ExitCode.OK;
            } catch (IgnorePatterns.InvalidPatternException invalid) {
                throw new ParameterException(spec.commandLine(), invalid.getMessage());
            }
        }
    }

    private static final class BomOption {
        @Option(names = "--bom", paramLabel = "FILE",
                description = "Enrich a CycloneDX 1.6 or 1.7 JSON BOM, retaining its version. Use a separate output file.")
        @Nullable private Path file;

        @Option(names = "--identify-jars",
                description = "Match local JARs against --bom using SHA-256, SHA-512, Maven coordinates and paths.")
        private boolean identifyJars;
    }

    private static final class LifecycleOption {
        @SuppressWarnings("unused")
        @Option(
                names = "--phase",
                paramLabel = "PHASE",
                description =
                        "Set the CycloneDX lifecycle phase: design, pre-build, build, "
                                + "post-build, operations, discovery or decommission. "
                                + "Omitted by default.")
        @Nullable private Phase phase;
    }

    private static final class ConfidenceOption {
        @SuppressWarnings("FieldMayBeFinal")
        @Option(
                names = "--confidence",
                paramLabel = "LEVEL",
                description =
                        "Report the credentials found in files that are rated at least LEVEL: "
                                + "low, medium or high (default: ${DEFAULT-VALUE}).")
        @Nonnull private Confidence level = Confidence.DEFAULT;
    }

    private static final class CertificateOptions {
        @SuppressWarnings("unused")
        @Option(
                names = "--ccadb",
                paramLabel = "FILE",
                description = "Use a local CCADB snapshot (.json.gz) instead of the bundled one.")
        @Nullable private Path ccadb;

        @SuppressWarnings("FieldMayBeFinal")
        @Option(
                names = "--trust-store",
                paramLabel = "PATH",
                converter = TrustStorePath.class,
                description =
                        "Treat a certificate file or directory inside the scan root as a trust store. "
                                + "Repeat to add paths.")
        @Nonnull private List<String> trustStores = new ArrayList<>();
    }

    private static final class TrustStorePath implements CommandLine.ITypeConverter<String> {
        @Override
        @Nonnull
        public String convert(@Nonnull String value) {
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
    }

    private static final class LanguageOption {
        @SuppressWarnings("FieldMayBeFinal")
        @Option(
                names = "--language",
                paramLabel = "LANGUAGE",
                completionCandidates = LanguageNames.class,
                description =
                        "Select a language: ${COMPLETION-CANDIDATES} (default: all). "
                                + "Repeat to add languages.")
        @Nonnull private EnumSet<Language> selected = EnumSet.noneOf(Language.class);
    }

    private static final class LanguageNames implements Iterable<String> {
        @Override
        @Nonnull
        public Iterator<String> iterator() {
            return Language.bundled().stream().map(Language::optionName).iterator();
        }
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
                        + String.join(", ", new LanguageNames()));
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
