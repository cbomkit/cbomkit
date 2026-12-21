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
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;
import org.cyclonedx.Version;
import org.cyclonedx.model.LifecycleChoice;
import org.pqca.files.IgnorePatterns;

/**
 * The target as entered on the command line, the absolute, normalized report destination, the
 * ignore patterns given with {@code --ignore} and the CycloneDX version to produce.
 *
 * @param phase the requested lifecycle phase, including any scanner default, or {@code null} if
 *     unspecified
 */
public record ScanRequest(
        @Nonnull String target,
        @Nonnull Path output,
        @Nonnull IgnorePatterns ignore,
        @Nonnull Version specVersion,
        @Nullable LifecycleChoice.Phase phase) {
    @Nonnull public static final Version DEFAULT_SPEC_VERSION = Version.VERSION_17;

    public ScanRequest {
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(ignore, "ignore");
        Objects.requireNonNull(specVersion, "specVersion");

        // Give all scanners the same absolute destination for report exclusions.
        output = output.toAbsolutePath().normalize();
    }

    public ScanRequest(
            @Nonnull String target,
            @Nonnull Path output,
            @Nonnull IgnorePatterns ignore,
            @Nonnull Version specVersion) {
        this(target, output, ignore, specVersion, null);
    }

    public ScanRequest(
            @Nonnull String target, @Nonnull Path output, @Nonnull IgnorePatterns ignore) {
        this(target, output, ignore, DEFAULT_SPEC_VERSION);
    }

    public ScanRequest(@Nonnull String target, @Nonnull Path output) {
        this(target, output, IgnorePatterns.NONE);
    }

    /** Resolve the target for scanners that accept a local directory. */
    @Nonnull
    public Path targetDirectory() throws IOException {
        Path path = Path.of(target).toRealPath();
        if (!Files.isDirectory(path)) {
            throw new IOException("Expected a directory: " + target);
        }
        return path;
    }

    /**
     * The patterns for a local directory: those of its {@code .cbomkitignore}, then those given
     * with {@code --ignore}.
     *
     * @throws IgnorePatterns.InvalidPatternException if the ignore file holds a malformed pattern
     */
    @Nonnull
    public IgnorePatterns ignoreIn(@Nonnull Path directory) throws IOException {
        return IgnorePatterns.fromFile(directory).and(ignore);
    }
}
