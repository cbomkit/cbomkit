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
import java.util.List;
import java.util.Objects;
import java.util.function.BiConsumer;
import org.pqca.files.DirectoryTree;
import org.pqca.files.FileErrors;
import org.pqca.files.PathFilter;
import org.pqca.files.ignore.IgnoreFile;
import org.pqca.files.ignore.IgnorePatterns;

/** The original scan target and the files to leave out. */
public final class ScanRequest {
    @Nonnull private final String target;
    @Nonnull private final IgnorePatterns ignorePatterns;
    @Nullable private final Path generatedCbom;
    @Nonnull private final BiConsumer<String, String> onSkip;

    /**
     * A local scan skips the generated CBOM if it already exists inside the target. File scanners
     * send each skipped path and its cause to {@code onSkip} as it occurs. The path is relative to
     * the scan root.
     */
    public ScanRequest(
            @Nonnull String target,
            @Nonnull IgnorePatterns ignorePatterns,
            @Nullable Path generatedCbom,
            @Nonnull BiConsumer<String, String> onSkip) {
        this.target = Objects.requireNonNull(target, "target");
        this.ignorePatterns = Objects.requireNonNull(ignorePatterns, "ignorePatterns");
        this.generatedCbom =
                generatedCbom == null ? null : generatedCbom.toAbsolutePath().normalize();
        this.onSkip = Objects.requireNonNull(onSkip, "onSkip");
    }

    public ScanRequest(@Nonnull String target) {
        this(target, IgnorePatterns.NONE, null, (path, cause) -> {});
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

    @Nonnull
    public BiConsumer<String, String> onSkip() {
        return onSkip;
    }

    /** Resolve the local target and combine the scanner's filter with the request's exclusions. */
    @Nonnull
    public DirectoryTree targetDirectory(@Nonnull PathFilter scannerFilter) throws IOException {
        // Code scans and plugins stop on the first traversal error.
        LocalDirectory directory = resolveLocalDirectory();
        PathFilter filter = directory.patterns().appliedTo(scannerFilter);
        return new DirectoryTree(directory.root(), directory.excludeScanFiles(filter));
    }

    public record LocalDirectory(
            @Nonnull Path root,
            @Nonnull IgnorePatterns patterns,
            @Nonnull List<Path> excludedFiles) {
        @Nonnull
        public PathFilter excludeScanFiles(@Nonnull PathFilter filter) {
            // Match exact names, including report names that contain glob characters.
            for (Path file : excludedFiles) {
                if (!file.startsWith(root)) continue;
                String path = root.relativize(file).toString();
                filter = filter.withoutFile(path.replace(root.getFileSystem().getSeparator(), "/"));
            }
            return filter;
        }
    }

    @Nonnull
    public LocalDirectory resolveLocalDirectory() throws IOException {
        // Resolve the root before reading the ignore file or comparing paths.
        Path root = directoryRoot();
        IgnorePatterns patterns = IgnoreFile.read(root).and(ignorePatterns);

        // A report outside the root can still have hard links inside it.
        Path ignoreFile = root.resolve(IgnoreFile.FILE_NAME);
        List<Path> excluded =
                generatedCbom == null
                        ? List.of(ignoreFile)
                        : List.of(ignoreFile, reportPath(generatedCbom));
        return new LocalDirectory(root, patterns, excluded);
    }

    @Nonnull
    private Path directoryRoot() throws IOException {
        // Use the same physical root for exclusions, traversal and evidence paths.
        final Path root;
        try {
            root = Path.of(target).toRealPath();
        } catch (NoSuchFileException missing) {
            throw new IOException(target + ": not found");
        } catch (IOException error) {
            throw FileErrors.readFailure(target, error);
        }

        // A single file cannot serve as a local scan root.
        if (!Files.isDirectory(root)) {
            throw new IOException("Expected a directory: " + target);
        }
        return root;
    }

    @Nonnull
    private static Path reportPath(@Nonnull Path file) throws IOException {
        // Resolve symlinks in the parent directory without following a link at the filename.
        @Nullable final Path parent = file.getParent();
        return parent != null && Files.isDirectory(parent)
                ? parent.toRealPath().resolve(file.getFileName())
                : file;
    }
}
