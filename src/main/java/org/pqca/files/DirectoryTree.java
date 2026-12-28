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
package org.pqca.files;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.FileVisitor;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.List;
import org.pqca.files.ScanCoverage.Reason;

/** The regular files below a local directory. Links and special files are skipped. */
public final class DirectoryTree implements FileTree {
    @Nonnull private final Path root;
    @Nonnull private final PathFilter filter;

    private final IgnorePatterns patterns;
    @Nullable private final Path report;

    public DirectoryTree(@Nonnull Path root, @Nonnull PathFilter filter) {
        this(root, filter, IgnorePatterns.NONE, null);
    }

    public DirectoryTree(
            Path root, PathFilter filter, IgnorePatterns patterns, @Nullable Path report) {
        this.patterns = patterns;
        this.report = report;
        this.root = root;
        this.filter = filter;
    }

    /** The directory that file locations are relative to. */
    @Nonnull
    public Path root() {
        return root;
    }

    @Override
    public void forEach(@Nonnull Visitor visitor) throws IOException {
        Files.walkFileTree(root, walker(visitor, new ScanCoverage(false), Mode.CODE, List.of()));
    }

    enum Mode {
        CODE,
        DIRECTORY
    }

    record Exclusion(Path path, @Nullable Object key) {
        boolean matches(Path file, @Nullable Object candidate) throws IOException {
            return key != null && candidate != null
                    ? key.equals(candidate)
                    : Files.isSameFile(path, file);
        }
    }

    private static void excludeAlias(Path file, List<Exclusion> excluded) throws IOException {
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) return;
        var attrs =
                Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        excluded.add(new Exclusion(file, attrs.fileKey()));
    }

    /** Directory scans exclude aliases and continue after recoverable read errors. */
    public void forEach(Visitor visitor, ScanCoverage coverage) throws IOException {
        var excluded = new ArrayList<Exclusion>();
        excludeAlias(root.resolve(IgnorePatterns.FILE_NAME), excluded);
        if (report != null) excludeAlias(report, excluded);
        Files.walkFileTree(root, walker(visitor, coverage, Mode.DIRECTORY, excluded));
    }

    @Nonnull
    FileVisitor<Path> walker(
            Visitor visitor, ScanCoverage coverage, Mode mode, List<Exclusion> excluded) {
        return new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                if (filter.directories().test(relative(dir))) return FileVisitResult.CONTINUE;
                if (mode == Mode.DIRECTORY) coverage.pruned();
                return FileVisitResult.SKIP_SUBTREE;
            }

            private boolean isAlias(Path file, BasicFileAttributes attrs) {
                if (!attrs.isRegularFile()) return false;
                for (var exclusion : excluded) {
                    try {
                        if (exclusion.matches(file, attrs.fileKey())) return true;
                    } catch (IOException changed) {
                        // Without file keys, either path can disappear before the comparison.
                        // Reading the file next reports its own error.
                    }
                }
                return false;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs)
                    throws IOException {
                String path = relative(file);
                if (!filter.files().test(path) || isAlias(file, attrs)) {
                    if (mode == Mode.DIRECTORY) coverage.ignored(patterns.ignoresFile(path));
                } else if (attrs.isRegularFile()) {
                    visitor.visit(new ScanFile(path, file, attrs.size(), root));
                } else if (mode == Mode.DIRECTORY) {
                    coverage.skip(path, attrs.isSymbolicLink() ? Reason.SYMLINK : Reason.SPECIAL);
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFileFailed(Path file, IOException error)
                    throws IOException {
                if (mode == Mode.CODE) throw error;
                if (file.equals(root)) throw new IOException(".: " + ScanCoverage.cause(error));
                String path = relative(file);
                // walkFileTree may fail to open a directory before preVisitDirectory runs.
                if (!filter.directories().test(path)) coverage.pruned();
                else if (Files.isDirectory(file, LinkOption.NOFOLLOW_LINKS))
                    coverage.unreadable(path, true, error);
                else if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                        && !filter.files().test(path)) coverage.ignored(patterns.ignoresFile(path));
                else coverage.unreadable(path, false, error);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path dir, IOException error)
                    throws IOException {
                if (error != null) {
                    if (mode == Mode.CODE) throw error;
                    if (dir.equals(root)) throw new IOException(".: " + ScanCoverage.cause(error));
                    coverage.unreadable(relative(dir), true, error);
                }
                return FileVisitResult.CONTINUE;
            }
        };
    }

    @Nonnull
    private String relative(@Nonnull Path path) {
        return root.relativize(path).toString().replace(path.getFileSystem().getSeparator(), "/");
    }
}
