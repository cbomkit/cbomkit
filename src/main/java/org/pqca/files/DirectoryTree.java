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
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;

/** Walk a local directory without following links, passing regular files to the visitor. */
public final class DirectoryTree implements FileTree {
    @Nonnull private final Path root;
    @Nonnull private final TraversalPolicy policy;

    public DirectoryTree(@Nonnull Path root, @Nonnull PathFilter filter) {
        this(root, new RegularFiles(filter));
    }

    public DirectoryTree(@Nonnull Path root, @Nonnull TraversalPolicy policy) {
        this.root = root;
        this.policy = policy;
    }

    /** Select entries by root-relative path and decide which traversal failures stop the walk. */
    public interface TraversalPolicy {
        boolean enter(@Nonnull String path);

        /** Called for every non-directory entry, including links and special files. */
        boolean include(
                @Nonnull String path, @Nonnull Path file, @Nonnull BasicFileAttributes attrs);

        default void failed(@Nonnull String path, @Nonnull Path file, @Nonnull IOException error)
                throws IOException {
            throw error;
        }

        default void listingFailed(@Nonnull String path, @Nonnull IOException error)
                throws IOException {
            throw error;
        }
    }

    private record RegularFiles(@Nonnull PathFilter filter) implements TraversalPolicy {
        @Override
        public boolean enter(@Nonnull String path) {
            return filter.directories().test(path);
        }

        @Override
        public boolean include(
                @Nonnull String path, @Nonnull Path file, @Nonnull BasicFileAttributes attrs) {
            return attrs.isRegularFile() && filter.files().test(path);
        }
    }

    /** The directory that file locations are relative to. */
    @Nonnull
    public Path root() {
        return root;
    }

    @Override
    public void forEach(@Nonnull Visitor visitor) throws IOException {
        Files.walkFileTree(root, walker(visitor));
    }

    @Nonnull
    FileVisitor<Path> walker(@Nonnull Visitor visitor) {
        return new SimpleFileVisitor<>() {
            @Override
            @Nonnull
            public FileVisitResult preVisitDirectory(
                    @Nonnull Path dir, @Nonnull BasicFileAttributes attrs) {
                return policy.enter(relative(dir))
                        ? FileVisitResult.CONTINUE
                        : FileVisitResult.SKIP_SUBTREE;
            }

            @Override
            @Nonnull
            public FileVisitResult visitFile(@Nonnull Path file, @Nonnull BasicFileAttributes attrs)
                    throws IOException {
                // Let the policy count every entry, but only pass regular files to the visitor.
                String path = relative(file);
                if (policy.include(path, file, attrs) && attrs.isRegularFile()) {
                    visitor.visit(new ScanFile(path, file, attrs.size(), root));
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            @Nonnull
            public FileVisitResult visitFileFailed(@Nonnull Path file, @Nonnull IOException error)
                    throws IOException {
                policy.failed(relative(file), file, error);
                return FileVisitResult.CONTINUE;
            }

            @Override
            @Nonnull
            public FileVisitResult postVisitDirectory(
                    @Nonnull Path dir, @Nullable IOException error) throws IOException {
                if (error != null) {
                    policy.listingFailed(relative(dir), error);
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
