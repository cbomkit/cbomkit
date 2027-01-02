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
package org.pqca.scan.file;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import org.pqca.scan.ScanOptions;
import org.pqca.scan.file.detect.credentials.Confidence;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.TypeConversionException;

/** Options shared by scanners that run the file detectors. Each scanner owns its own specs. */
public final class FileScanOptions {
    @Nonnull
    private final OptionSpec confidence =
            OptionSpec.builder("--confidence")
                    .type(Confidence.class)
                    .converters(FileScanOptions::parseConfidence)
                    .defaultValue(Confidence.DEFAULT.name().toLowerCase(Locale.ROOT))
                    .paramLabel("LEVEL")
                    .description(
                            "Report the credentials found in files that are rated at least LEVEL: "
                                    + "low, medium or high (default: ${DEFAULT-VALUE}).")
                    .build();

    @Nonnull
    private final OptionSpec maxFileSize =
            OptionSpec.builder("--max-file-size")
                    .type(FileSizeLimit.class)
                    .converters(FileScanOptions::parseSize)
                    .defaultValue("4MiB")
                    .paramLabel("SIZE")
                    .description(
                            "Read files of at most SIZE: bytes, or a number followed by B, KiB or "
                                    + "MiB, up to 256MiB (default: ${DEFAULT-VALUE}).")
                    .build();

    @Nonnull
    private final OptionSpec ccadb =
            OptionSpec.builder("--ccadb")
                    .type(Path.class)
                    .paramLabel("FILE")
                    .description(
                            "Use a local CCADB snapshot (.json.gz) instead of the bundled one.")
                    .build();

    @Nonnull
    private final OptionSpec trustStores =
            OptionSpec.builder("--trust-store")
                    .type(List.class)
                    .auxiliaryTypes(String.class)
                    .converters(FileScanOptions::trustStorePath)
                    .paramLabel("PATH")
                    .description(
                            "Treat a certificate file or directory inside the scan root as a trust store. "
                                    + "Repeat to add paths.")
                    .build();

    @Nonnull
    private final OptionSpec showSkipped =
            OptionSpec.builder("--show-skipped")
                    .type(boolean.class)
                    .description(
                            "List skipped paths and causes on stderr. Exposes file and directory names.")
                    .build();

    @Nonnull
    private final OptionSpec failOnPartial =
            OptionSpec.builder("--fail-on-partial")
                    .type(boolean.class)
                    .description(
                            "Fail on unreadable included paths in directory scans. Routine skips, including files over the size limit, do not trigger this flag. Image errors are always fatal.")
                    .build();

    public void configure(@Nonnull ScanOptions options) {
        options.addOption(showSkipped);
        options.addOption(failOnPartial);
        options.addOption(confidence);
        options.addOption(maxFileSize);
        options.addOption(ccadb);
        options.addOption(trustStores);
    }

    @Nonnull
    public Confidence confidence() {
        // Scanners can also be called directly, without a command-line parse.
        return Objects.requireNonNullElse(confidence.getValue(), Confidence.DEFAULT);
    }

    @Nonnull
    public FileSizeLimit maxFileSize() {
        return Objects.requireNonNullElse(maxFileSize.getValue(), FileSizeLimit.DEFAULT);
    }

    @Nullable public Path ccadb() {
        return ccadb.getValue();
    }

    @Nonnull
    public List<String> trustStores() {
        return Objects.requireNonNullElse(trustStores.getValue(), List.of());
    }

    @Nonnull
    private static Confidence parseConfidence(@Nonnull String value) {
        return Confidence.parse(value)
                .orElseThrow(() -> new TypeConversionException("Expected low, medium or high"));
    }

    @Nonnull
    private static FileSizeLimit parseSize(@Nonnull String value) {
        try {
            return FileSizeLimit.parse(value);
        } catch (IllegalArgumentException invalid) {
            throw new TypeConversionException(invalid.getMessage());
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

        // A trust store must name a location below the scan root.
        String path = String.join("/", parts);
        if (path.isBlank()) {
            throw new TypeConversionException("Expected a file or directory under the scan root");
        }
        return path;
    }
}
