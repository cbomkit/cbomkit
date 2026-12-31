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
package org.pqca.scan.file.directory;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.*;

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import java.util.concurrent.Callable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.CliLogger;
import org.pqca.files.DirectoryTree;
import org.pqca.files.ExcludedFile;
import org.pqca.files.FileTree;
import org.pqca.files.IgnorePatterns;
import org.pqca.files.PathFilter;
import org.pqca.files.ScanCoverage;
import org.pqca.files.ScanFile;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.file.detect.DetectorChain;
import org.pqca.scan.file.detect.FileAnalyzer;

class DirectoryScanPolicyTest {
    @Nonnull @TempDir Path temp;

    @Test
    void visitorFailuresAlwaysStopTheWalk() throws Exception {
        // Simulate an analyzer failure after traversal has successfully located the file.
        Files.writeString(temp.resolve("file"), "hello");
        var target = new ScanRequest(temp.toString()).resolveLocalDirectory();
        var coverage = new ScanCoverage(false);
        var error = new IOException("detection failed");
        FileTree.Visitor visitor =
                file -> {
                    throw error;
                };

        // Only traversal failures can be recovered by the directory walk.
        var tree = new DirectoryTree(target.root(), new DirectoryScanPolicy(target, coverage));
        assertSame(error, assertThrows(IOException.class, () -> tree.forEach(visitor)));
        assertFalse(coverage.counts().partial());
    }

    @ParameterizedTest
    @ValueSource(strings = {"report.json", ".cbomkitignore"})
    void symlinkReplacementMakesTheScanPartialWithoutFileKeys(@Nonnull String name)
            throws Exception {
        // List a regular file alongside one readable input so strict mode matters.
        Path root = temp.toRealPath();
        Path excluded = Files.writeString(root.resolve(name), "previous");
        Path plain = Files.writeString(root.resolve("plain"), "hello");
        Path file = Files.writeString(root.resolve("entry"), "text");
        var listed = Files.readAttributes(file, BasicFileAttributes.class);
        var coverage = new ScanCoverage(true);
        var policy = policyWithoutFileKeys(root, excluded, coverage);
        var visitor = analyzer(coverage);
        visitor.visit(new ScanFile("plain", plain, Files.size(plain), root));

        // Replace the entry after listing, before the policy checks for hard links.
        Files.delete(file);
        Files.createSymbolicLink(file, excluded);
        assertTrue(policy.include("entry", file, listed));
        String message =
                log(() -> {
                    visitor.visit(new ScanFile("entry", file, listed.size(), root));
                    return null;
                });

        // The read policy must see the replacement even when the link points to an exclusion.
        assertEquals("[INFO] Skipped entry: replaced", message);
        var counts = coverage.counts();
        assertEquals(1, counts.examined());
        assertEquals(0, counts.ignored());
        assertTrue(counts.fails(true));
        assertFalse(counts.fails(false));
    }

    @ParameterizedTest
    @ValueSource(strings = {"report.json", "b"})
    void aliasChecksWithoutFileKeysDoNotStopTheScan(@Nonnull String deleted) throws Exception {
        // Capture the file's attributes before changing the directory.
        Path root = temp.toRealPath();
        Path report = Files.writeString(root.resolve("report.json"), "previous");
        Path alias = Files.createLink(root.resolve("alias"), report);
        Path file = Files.writeString(root.resolve("b"), "text");
        var attrs = Files.readAttributes(file, BasicFileAttributes.class);
        var coverage = new ScanCoverage(false);

        // Confirm that the fallback recognizes the alias before either path disappears.
        var policy = policyWithoutFileKeys(root, report, coverage);
        assertFalse(
                policy.include(
                        "alias", alias, Files.readAttributes(alias, BasicFileAttributes.class)));
        assertEquals(1, coverage.counts().ignored());

        // Either side of the comparison can disappear after the walk lists it.
        Files.delete(root.resolve(deleted));
        assertTrue(policy.include("b", file, attrs));
        analyzer(coverage).visit(new ScanFile("b", file, attrs.size(), root));
        assertEquals(deleted.equals("b"), coverage.counts().partial());
        assertEquals(deleted.equals("b") ? 0 : 1, coverage.counts().examined());
    }

    @Nonnull
    private static DirectoryScanPolicy policyWithoutFileKeys(
            @Nonnull Path root, @Nonnull Path excluded, @Nonnull ScanCoverage coverage) {
        // Force path comparison even on filesystems that supply keys.
        return new DirectoryScanPolicy(
                root,
                IgnorePatterns.NONE,
                PathFilter.ALL.files(),
                List.of(new ExcludedFile(excluded, null)),
                coverage);
    }

    @Nonnull
    private static FileTree.Visitor analyzer(@Nonnull ScanCoverage coverage) {
        // Exercise the real read policy without loading any detectors.
        var empty = new DetectorChain(List.of());
        return new FileAnalyzer(empty, empty, List.of(), nodes -> {})
                .visitor(coverage, FileAnalyzer.ReadPolicy.DIRECTORY);
    }

    @Test
    void aListingThatFailsPartwayKeepsEarlierFilesAndContinues() throws Exception {
        // Simulate a successful visit followed by a directory listing error.
        var target = new ScanRequest(temp.toString()).resolveLocalDirectory();
        Path sub = Files.createDirectory(target.root().resolve("sub"));
        Files.writeString(sub.resolve("key"), "text");
        var coverage = new ScanCoverage(true);
        var policy = new DirectoryScanPolicy(target, coverage);
        new DirectoryTree(target.root(), policy).forEach(analyzer(coverage));

        // Keep the earlier result and report a partial scan without disclosing the error text.
        String log =
                log(() -> {
                    policy.listingFailed("sub", new IOException("/secret/path"));
                    return null;
                });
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
                                () -> policy.listingFailed("", new IOException("private")))
                        .getMessage());
    }

    @Test
    void unreadableRootOrIgnoreFileIsFatal() throws Exception {
        // Prepare a root with a valid ignore file before changing permissions.
        Path root = Files.createDirectory(temp.resolve("root")).toRealPath();
        Path ignore = Files.writeString(root.resolve(IgnorePatterns.FILE_NAME), "*.tmp");
        assumeTrue(Files.getFileStore(root).supportsFileAttributeView("posix"));
        var none = PosixFilePermissions.fromString("---------");
        var before = Files.getPosixFilePermissions(root);
        var request = new ScanRequest(root.toString());

        // The ignore file must be readable when building the tree.
        Files.setPosixFilePermissions(ignore, none);
        assumeFalse(Files.isReadable(ignore));
        assertEquals(
                ".cbomkitignore: permission denied",
                assertThrows(IOException.class, request::resolveLocalDirectory).getMessage());

        // Make the root inaccessible after the tree is configured.
        Files.delete(ignore);
        var policy =
                new DirectoryScanPolicy(request.resolveLocalDirectory(), new ScanCoverage(false));
        var tree = new DirectoryTree(root, policy);
        Files.setPosixFilePermissions(root, none);
        try {
            assertEquals(
                    ".: permission denied",
                    assertThrows(IOException.class, () -> tree.forEach(file -> {})).getMessage());
        } finally {
            Files.setPosixFilePermissions(root, before);
        }
    }

    @Test
    void onlyADirectoryPatternPrunesAnUnreadableDirectory() throws Exception {
        // Make the directory fail to open before the walk can enter it.
        Path hidden = Files.createDirectories(temp.resolve("docs/private"));
        assumeTrue(Files.getFileStore(temp).supportsFileAttributeView("posix"));
        var before = Files.getPosixFilePermissions(hidden);
        Files.setPosixFilePermissions(hidden, PosixFilePermissions.fromString("---------"));
        try {
            assumeFalse(Files.isReadable(hidden));
            assertEquals(
                    "No files examined: skipped 1 (1 unreadable directory)."
                            + " Use --show-skipped for paths.",
                    failure("docs/*"));
            assertEquals(
                    "No files examined: pruned 1 directory. Check --ignore and .cbomkitignore.",
                    failure("docs/private/"));
        } finally {
            Files.setPosixFilePermissions(hidden, before);
        }
    }

    @Nonnull
    private String failure(@Nonnull String pattern) {
        // Exercise the same exclusions and coverage check as a directory scan.
        IgnorePatterns patterns = IgnorePatterns.of(List.of(pattern));
        var request = new ScanRequest(temp.toString(), patterns, null);
        return assertThrows(
                        IOException.class, () -> new DirectoryScanner().scan(request, nodes -> {}))
                .getMessage();
    }

    @Nonnull
    private static String log(@Nonnull Callable<?> action) throws Exception {
        var log = new StringWriter();
        CliLogger.LOG.withWriter(new PrintWriter(log), action);
        return log.toString().strip();
    }
}
