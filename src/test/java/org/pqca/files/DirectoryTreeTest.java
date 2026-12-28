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
import static org.junit.jupiter.api.Assumptions.*;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.Callable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.CliLogger;

class DirectoryTreeTest {
    @TempDir Path temp;

    @Test
    void detectsAliasesWithoutFileKeys() throws IOException {
        Path dir = root();
        for (String name : List.of("report.json", ".cbomkitignore")) {
            Path original = Files.writeString(dir.resolve(name), "previous");
            Path alias = Files.createLink(dir.resolve(name + "-alias"), original);
            var exclusion = new DirectoryTree.Exclusion(original, null);
            assertTrue(exclusion.matches(alias, null));
            assertFalse(exclusion.matches(Files.createFile(dir.resolve(name + "-other")), null));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"report.json", "b"})
    void aliasChecksWithoutFileKeysDoNotStopTheScan(String deleted) throws Exception {
        Path root = root();
        Path report = Files.writeString(root.resolve("report.json"), "previous");
        Path alias = Files.createLink(root.resolve("alias"), report);
        Path file = Files.writeString(root.resolve("b"), "text");
        var attrs = Files.readAttributes(file, BasicFileAttributes.class);
        var coverage = new ScanCoverage(false);

        // Windows has no file keys, so every regular file is compared by path.
        var walker =
                new DirectoryTree(root, PathFilter.ALL)
                        .walker(
                                input -> {
                                    try (var stream = input.open()) {
                                        coverage.examined();
                                    } catch (IOException error) {
                                        coverage.readFailure(input, error);
                                    }
                                },
                                coverage,
                                DirectoryTree.Mode.DIRECTORY,
                                List.of(new DirectoryTree.Exclusion(report, null)));
        walker.visitFile(alias, attrs);
        assertEquals(1, coverage.counts().ignored());

        // Either side of the comparison can disappear after the walk lists it.
        Files.delete(root.resolve(deleted));
        walker.visitFile(file, attrs);
        assertEquals(deleted.equals("b"), coverage.counts().partial());
        assertEquals(deleted.equals("b") ? 0 : 1, coverage.counts().examined());
    }

    @Test
    void aReplacedParentDirectoryIsNotFollowed() throws Exception {
        Path root = root();
        Path sub = Files.createDirectory(root.resolve("sub"));
        Files.writeString(sub.resolve("key"), "inside");
        Path outside = Files.createDirectory(temp.resolve("outside"));
        Files.writeString(outside.resolve("key"), "outside");

        // Replace the parent after the walk has listed the file.
        Files.move(sub, temp.resolve("moved"));
        Files.createSymbolicLink(sub, outside);
        var file = new ScanFile("sub/key", sub.resolve("key"), 6, root);

        assertReplaced(file, assertThrows(IOException.class, file::open));
        assertReplaced(file, assertThrows(IOException.class, file::openChecked));
    }

    @Test
    void aFileReplacedByANamedPipeDoesNotBlock() throws Exception {
        Path root = root();
        Path pipe = root.resolve("key");
        try {
            assumeTrue(new ProcessBuilder("mkfifo", pipe.toString()).start().waitFor() == 0);
        } catch (IOException missing) {
            assumeTrue(false, "mkfifo is unavailable");
        }
        var file = new ScanFile("key", pipe, 6, root);

        assertTimeoutPreemptively(
                Duration.ofSeconds(10),
                () -> {
                    assertReplaced(file, assertThrows(IOException.class, file::open));
                    assertReplaced(file, assertThrows(IOException.class, file::openChecked));
                });
    }

    @Test
    void nestedFilesOpenBelowTheRoot() throws Exception {
        Path root = root();
        Path key = Files.createDirectories(root.resolve("a/b")).resolve("key");
        Files.writeString(key, "inside");
        var file = new ScanFile("a/b/key", key, 6, root);
        try (var input = file.open();
                var checked = file.openChecked()) {
            assertEquals("inside", new String(input.readAllBytes()));
            assertEquals("inside", new String(checked.readAllBytes()));
        }
    }

    @Test
    void aListingThatFailsPartwayKeepsEarlierFilesAndContinues() throws Exception {
        Path root = root();
        Path sub = Files.createDirectory(root.resolve("sub"));
        var coverage = new ScanCoverage(true);
        var walker =
                new DirectoryTree(root, PathFilter.ALL)
                        .walker(
                                file -> coverage.examined(),
                                coverage,
                                DirectoryTree.Mode.DIRECTORY,
                                List.of());
        Path key = Files.writeString(sub.resolve("key"), "text");
        walker.visitFile(key, Files.readAttributes(key, BasicFileAttributes.class));

        String log = log(() -> walker.postVisitDirectory(sub, new IOException("/secret/path")));
        assertEquals("[INFO] Skipped sub: cannot read", log);
        var counts = coverage.counts();
        assertEquals(1, counts.examined());
        assertTrue(counts.partial());
        assertTrue(counts.fails(true));
        assertFalse(counts.fails(false));
        assertEquals(
                "[WARN] Partial scan: examined 1 file; skipped 1 (1 unreadable directory).",
                log(() -> {
                    coverage.check(false, false);
                    return null;
                }));

        // The root itself must be listed completely.
        assertEquals(
                ".: cannot read",
                assertThrows(
                                IOException.class,
                                () -> walker.postVisitDirectory(root, new IOException("private")))
                        .getMessage());
    }

    @Test
    void unreadableRootOrIgnoreFileIsFatal() throws Exception {
        Path root = root();
        Path ignore = Files.writeString(root.resolve(IgnorePatterns.FILE_NAME), "*.tmp");
        assumeTrue(Files.getFileStore(root).supportsFileAttributeView("posix"));
        var none = PosixFilePermissions.fromString("---------");
        var before = Files.getPosixFilePermissions(root);

        Files.setPosixFilePermissions(ignore, none);
        assumeFalse(Files.isReadable(ignore));
        assertEquals(
                ".cbomkitignore: permission denied",
                assertThrows(IOException.class, () -> IgnorePatterns.fromFile(root)).getMessage());
        Files.setPosixFilePermissions(root, none);
        try {
            var tree = new DirectoryTree(root, PathFilter.ALL);
            assertEquals(
                    ".: permission denied",
                    assertThrows(
                                    IOException.class,
                                    () -> tree.forEach(file -> {}, new ScanCoverage(false)))
                            .getMessage());
        } finally {
            Files.setPosixFilePermissions(root, before);
        }
    }

    @Test
    void onlyADirectoryPatternPrunesAnUnreadableDirectory() throws Exception {
        Path root = root();
        Path hidden = Files.createDirectories(root.resolve("docs/private"));
        assumeTrue(Files.getFileStore(root).supportsFileAttributeView("posix"));
        var before = Files.getPosixFilePermissions(hidden);
        Files.setPosixFilePermissions(hidden, PosixFilePermissions.fromString("---------"));
        try {
            assumeFalse(Files.isReadable(hidden));
            assertEquals(
                    "No files examined: skipped 1 (1 unreadable directory)."
                            + " Use --show-skipped for paths.",
                    failure(root, "docs/*"));
            assertEquals(
                    "No files examined: pruned 1 directory. Check --ignore and .cbomkitignore.",
                    failure(root, "docs/private/"));
        } finally {
            Files.setPosixFilePermissions(hidden, before);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void hintsNameTheExclusionsEachScannerUses(boolean image) {
        var coverage = new ScanCoverage(false);
        coverage.ignored(true);
        coverage.skip("empty", ScanCoverage.Reason.EMPTY);
        assertEquals(
                "No files examined: ignored 1; skipped 1 (1 empty). "
                        + (image ? "Check --ignore." : "Check --ignore and .cbomkitignore.")
                        + " Use --show-skipped for paths.",
                assertThrows(IOException.class, () -> coverage.check(image, false)).getMessage());
    }

    @Test
    void aDirectoryNamedLikeTheIgnoreFileHoldsNoPatterns() throws Exception {
        Path root = root();
        Files.createDirectory(root.resolve(IgnorePatterns.FILE_NAME));
        assertTrue(IgnorePatterns.fromFile(root).isEmpty());
    }

    private Path root() throws IOException {
        return Files.createDirectory(temp.resolve("root")).toRealPath();
    }

    private static String failure(Path root, String pattern) {
        IgnorePatterns patterns = IgnorePatterns.of(List.of(pattern));
        var coverage = new ScanCoverage(false);
        var tree = new DirectoryTree(root, patterns.appliedTo(PathFilter.ALL), patterns, null);
        return assertThrows(
                        IOException.class,
                        () -> {
                            tree.forEach(file -> coverage.examined(), coverage);
                            coverage.check(false, false);
                        })
                .getMessage();
    }

    private static void assertReplaced(ScanFile file, IOException error) throws Exception {
        assertEquals(
                "[INFO] Skipped " + file.path() + ": replaced",
                log(() -> {
                    new ScanCoverage(true).readFailure(file, error);
                    return null;
                }));
    }

    private static String log(Callable<?> action) throws Exception {
        var log = new StringWriter();
        CliLogger.LOG.withWriter(new PrintWriter(log), action);
        return log.toString().strip();
    }
}
