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

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;

/** The regular files below a local directory. Links and special files are skipped. */
public final class DirectoryTree implements FileTree {
    @Nonnull private final Path root;
    @Nonnull private final PathFilter filter;

    private final ScanCoverage coverage;

    public DirectoryTree(@Nonnull Path root, @Nonnull PathFilter filter) {
        this(root, filter, new ScanCoverage());
    }

    public DirectoryTree(Path root, PathFilter filter, ScanCoverage coverage) {
        this.coverage = coverage;
        this.root = root;
        this.filter = filter;
    }

    @Override
    public void forEach(@Nonnull Visitor visitor) throws IOException {
        // Walk without following links, so every visited file lies below the root.
        Files.walkFileTree(
                root,
                new SimpleFileVisitor<>() {
                    @Nonnull
                    @Override
                    public FileVisitResult preVisitDirectory(
                            @Nonnull Path dir, @Nonnull BasicFileAttributes attrs) {
                        if (filter.directories().test(relative(dir))) {
                            return FileVisitResult.CONTINUE;
                        }
                        coverage.pruned();
                        return FileVisitResult.SKIP_SUBTREE;
                    }

                    @Nonnull
                    @Override
                    public FileVisitResult visitFile(
                            @Nonnull Path file, @Nonnull BasicFileAttributes attrs)
                            throws IOException {
                        String path = relative(file);
                        if (!filter.files().test(path)) {
                            coverage.ignored();
                        } else if (!attrs.isRegularFile()) {
                            coverage.skip(path, "link or special file");
                        } else {
                            visitor.visit(new ScanFile(path, file));
                        }
                        return FileVisitResult.CONTINUE;
                    }
                });
    }

    @Nonnull
    private String relative(@Nonnull Path path) {
        return root.relativize(path).toString().replace(path.getFileSystem().getSeparator(), "/");
    }
}
