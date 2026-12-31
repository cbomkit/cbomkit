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

import static org.junit.jupiter.api.Assertions.*;

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.scan.ScanRequest;

class DirectoryTreeTest {
    @Nonnull @TempDir Path temp;

    @Test
    void policySeesLinksButOnlyRegularFilesReachTheVisitor() throws Exception {
        // A policy can inspect every entry, even when it accepts everything.
        Path root = root();
        Path file = Files.writeString(root.resolve("input"), "hello");
        Files.createSymbolicLink(root.resolve("link"), file);
        var seen = new HashSet<String>();
        var policy =
                new DirectoryTree.TraversalPolicy() {
                    @Override
                    public boolean enter(@Nonnull String path) {
                        return true;
                    }

                    @Override
                    public boolean include(
                            @Nonnull String path,
                            @Nonnull Path entry,
                            @Nonnull BasicFileAttributes attrs) {
                        seen.add(path);
                        return true;
                    }
                };

        // The walk enforces the regular-file guarantee independently of the policy.
        var visited = new ArrayList<String>();
        new DirectoryTree(root, policy).forEach(input -> visited.add(input.path()));
        assertEquals(Set.of("input", "link"), seen);
        assertEquals(List.of("input"), visited);
    }

    @Test
    void aPlainTreePropagatesTraversalErrors() throws Exception {
        // Code scans and plugins use the plain tree.
        Path root = root();
        var tree = new ScanRequest(root.toString()).targetDirectory(PathFilter.ALL);
        var walker = tree.walker(file -> fail("Unexpected file"));

        // Opening a child and finishing its listing are separate NIO failure callbacks.
        Path child = tree.root().resolve("child");
        var error = new IOException("cannot list child");
        assertSame(
                error, assertThrows(IOException.class, () -> walker.visitFileFailed(child, error)));
        assertSame(
                error,
                assertThrows(IOException.class, () -> walker.postVisitDirectory(child, error)));
    }

    @Test
    void detectsAliasesWithoutFileKeys() throws IOException {
        // Simulate a filesystem that requires comparing the two paths directly.
        Path dir = root();
        for (String name : List.of("report.json", ".cbomkitignore")) {
            // Only hard links to the original file are aliases.
            Path original = Files.writeString(dir.resolve(name), "previous");
            Path alias = Files.createLink(dir.resolve(name + "-alias"), original);
            Path other = Files.createFile(dir.resolve(name + "-other"));
            var exclusion = new ExcludedFile(original, null);
            assertTrue(exclusion.matches(dir, alias, null));
            assertFalse(exclusion.matches(dir, other, null));

            // A replacement symlink at the excluded path must not hide its target.
            Files.delete(original);
            Files.createSymbolicLink(original, alias);
            assertFalse(exclusion.matches(dir, alias, null));
        }
    }

    @Nonnull
    private Path root() throws IOException {
        return Files.createDirectory(temp.resolve("root")).toRealPath();
    }
}
