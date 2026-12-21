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
package org.pqca.scan;

import jakarta.annotation.Nonnull;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.cyclonedx.Version;
import org.cyclonedx.model.LifecycleChoice.Phase;
import picocli.CommandLine.Help.Visibility;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.TypeConversionException;

/** Shared option builders and additional options for one scanner subcommand. */
public final class ScanOptions {
    @Nonnull private final List<OptionSpec> additional = new ArrayList<>();

    @Nonnull
    private final OptionSpec.Builder output =
            OptionSpec.builder("-o", "--output")
                    .type(Path.class)
                    .required(true)
                    .paramLabel("FILE")
                    .description("Write the CycloneDX JSON CBOM to FILE.");

    @Nonnull
    private final OptionSpec.Builder specVersion =
            OptionSpec.builder("--spec-version")
                    .type(Version.class)
                    .converters(ScanOptions::parseVersion)
                    .defaultValue(Version.VERSION_17.getVersionString())
                    .paramLabel("VERSION")
                    .description("CycloneDX version: 1.6 or 1.7 (default: ${DEFAULT-VALUE}).");

    @Nonnull
    private final OptionSpec.Builder ignore =
            OptionSpec.builder("--ignore")
                    .type(List.class)
                    .auxiliaryTypes(String.class)
                    .initialValue(List.of())
                    .paramLabel("PATTERN")
                    .description(
                            "Leave out the files and directories that match PATTERN. "
                                    + "Repeat to add patterns.");

    @Nonnull
    private final OptionSpec.Builder phase =
            OptionSpec.builder("--phase")
                    .type(Phase.class)
                    .converters(ScanOptions::parsePhase)
                    .paramLabel("PHASE");

    @Nonnull
    public OptionSpec.Builder output() {
        return output;
    }

    @Nonnull
    public OptionSpec.Builder specVersion() {
        return specVersion;
    }

    @Nonnull
    public OptionSpec.Builder ignore() {
        return ignore;
    }

    @Nonnull
    public OptionSpec.Builder phase() {
        return phase;
    }

    /** Keep the spec on the plugin and read its resolved value in {@link ScannerPlugin#scan}. */
    public void addOption(@Nonnull OptionSpec option) {
        additional.add(option);
    }

    /** Build the shared options after the scanner has set its defaults. */
    public void addTo(@Nonnull CommandSpec command) {
        // Show output and exclusion defaults only when the plugin supplies them.
        for (final OptionSpec.Builder option : List.of(output, ignore)) {
            if (option.defaultValue() != null) {
                option.showDefaultValue(Visibility.ALWAYS);
            }
        }

        // Describe an absent phase explicitly so help never displays a null default.
        phase.description(
                "Set the CycloneDX lifecycle phase: design, pre-build, build, "
                        + "post-build, operations, discovery or decommission"
                        + (phase.defaultValue() == null
                                ? ". Omitted by default."
                                : " (default: ${DEFAULT-VALUE})."));

        // Register shared names first so Picocli catches collisions with plugin options.
        command.addOption(output.build())
                .addOption(specVersion.build())
                .addOption(ignore.build())
                .addOption(phase.build());
        additional.forEach(command::addOption);
    }

    @Nonnull
    private static Version parseVersion(@Nonnull String value) {
        return switch (value) {
            case "1.6" -> Version.VERSION_16;
            case "1.7" -> Version.VERSION_17;
            default -> throw new TypeConversionException("Expected CycloneDX version 1.6 or 1.7");
        };
    }

    @Nonnull
    private static Phase parsePhase(@Nonnull String value) {
        try {
            return Phase.fromString(value);
        } catch (IllegalArgumentException invalid) {
            throw new TypeConversionException("Unknown CycloneDX lifecycle phase '" + value + "'");
        }
    }
}
