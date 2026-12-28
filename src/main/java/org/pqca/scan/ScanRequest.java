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
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Objects;
import org.pqca.CliLogger;
import org.pqca.files.DirectoryTree;
import org.pqca.files.IgnorePatterns;
import org.pqca.files.PathFilter;
import org.pqca.files.ScanCoverage;

/** The original scan target and the files to leave out. */
public final class ScanRequest {
    @Nonnull private final String target;
    @Nonnull private final IgnorePatterns ignorePatterns;
    @Nullable private final Path generatedCbom;

    /** A local scan skips the generated CBOM if it already exists inside the target. */
    public ScanRequest(
            @Nonnull String target,
            @Nonnull IgnorePatterns ignorePatterns,
            @Nullable Path generatedCbom) {
        this.target = Objects.requireNonNull(target, "target");
        this.ignorePatterns = Objects.requireNonNull(ignorePatterns, "ignorePatterns");
        this.generatedCbom =
                generatedCbom == null ? null : generatedCbom.toAbsolutePath().normalize();
    }

    public ScanRequest(@Nonnull String target) {
        this(target, IgnorePatterns.NONE, null);
    }

    @Nonnull
    public String target() {
        return target;
    }

    /** Virtual filesystems such as images only use the supplied ignore patterns. */
    @Nonnull
    public IgnorePatterns ignorePatterns() {
        return ignorePatterns;
    }

    /** Resolve the local target and combine the scanner's filter with the request's exclusions. */
    @Nonnull
    public DirectoryTree targetDirectory(@Nonnull PathFilter scannerFilter) throws IOException {
        // Use the same physical root for exclusions, traversal and evidence paths.
        final Path root;
        try {
            root = Path.of(target).toRealPath();
        } catch (NoSuchFileException missing) {
            throw new IOException(CliLogger.escape(target) + ": not found");
        } catch (IOException error) {
            throw new IOException(CliLogger.escape(target) + ": " + ScanCoverage.cause(error));
        }
        if (!Files.isDirectory(root)) {
            throw new IOException("Expected a directory: " + CliLogger.escape(target));
        }

        // Apply the ignore patterns and skip the root ignore file itself.
        final IgnorePatterns patterns = IgnorePatterns.fromFile(root).and(ignorePatterns);
        final PathFilter filter =
                patterns.appliedTo(scannerFilter).withoutFile(IgnorePatterns.FILE_NAME);
        return new DirectoryTree(root, excludeGeneratedCbom(root, filter), patterns, generatedCbom);
    }

    @Nonnull
    private PathFilter excludeGeneratedCbom(@Nonnull Path root, @Nonnull PathFilter filter)
            throws IOException {
        // Direct scans can run without a report destination.
        if (generatedCbom == null) {
            return filter;
        }

        // Resolve symlinks in the parent directory without following a link at the filename.
        final Path file = generatedCbom;
        @Nullable final Path parent = file.getParent();
        final Path report =
                parent != null && Files.isDirectory(parent)
                        ? parent.toRealPath().resolve(file.getFileName())
                        : file;
        if (!report.startsWith(root)) {
            return filter;
        }

        // Match only the report's exact path, even if its name contains glob characters.
        final String relative = root.relativize(report).toString();
        return filter.withoutFile(relative.replace(root.getFileSystem().getSeparator(), "/"));
    }
}
