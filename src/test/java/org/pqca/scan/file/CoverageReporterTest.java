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

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.CliLogger.LOG;

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.AccessDeniedException;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.pqca.scan.file.ScanCoverage.Counts;
import org.pqca.scan.file.ScanCoverage.Reason;
import org.pqca.scan.file.ScanCoverage.Target;

class CoverageReporterTest {
    @Nonnull private final CoverageReporter reporter = new CoverageReporter(false);

    @Test
    void emptyTargetsNameTheScannerInput() {
        assertEquals(
                "No files examined: the directory has no files.",
                failure(new ScanCoverage(Target.DIRECTORY)));
        assertEquals(
                "No files examined: the image has no files.",
                failure(new ScanCoverage(Target.IMAGE)));
    }

    @Test
    void zeroSkipCountsDoNotSuggestListingPaths() {
        var counts =
                new Counts(
                        Target.DIRECTORY,
                        0,
                        0,
                        0,
                        Map.of(Reason.UNREADABLE, 0L),
                        false,
                        FileSizeLimit.DEFAULT);
        var error = assertThrows(IOException.class, () -> reporter.report(counts, true));
        assertEquals("No files examined: the directory has no files.", error.getMessage());
    }

    @Test
    void hintsNameTheExclusionsEachScannerUses() {
        // Both scanners can match an ignore pattern and skip an empty file.
        var directory = new ScanCoverage(Target.DIRECTORY);
        var image = new ScanCoverage(Target.IMAGE);
        for (var coverage : List.of(directory, image)) {
            coverage.ignoredByPattern();
            coverage.skip("empty", Reason.EMPTY);
        }

        // Only directory scans read an ignore file.
        String details = "No files examined: ignored 1; skipped 1 (1 empty). ";
        assertEquals(
                details + "Check --ignore and .cbomkitignore. Use --show-skipped for paths.",
                failure(directory));
        assertEquals(details + "Check --ignore. Use --show-skipped for paths.", failure(image));
    }

    @Test
    void zeroExaminedTakesPrecedenceOverPartialCoverage() {
        // The previous report should not trigger a suggestion to edit ignore patterns.
        var coverage = new ScanCoverage(Target.DIRECTORY);
        coverage.excludedScanFile();
        coverage.unreadableFile("missing", new IOException());

        assertEquals(
                "No files examined: ignored 1; skipped 1 (1 unreadable). Use --show-skipped for paths.",
                failure(coverage));
    }

    @Test
    void skippedPathsAreStreamedInTraversalOrderBeforeTheSummary() throws Exception {
        // Capture the messages while entries are still being visited.
        var verbose = new CoverageReporter(true);
        var coverage = new ScanCoverage(Target.DIRECTORY, verbose::skipped);
        var output = new StringWriter();
        var paths =
                List.of(
                        "[INFO] Skipped private: permission denied",
                        "[INFO] Skipped empty\\u{000A}file: empty");
        String message =
                "Partial scan: examined 1 file; skipped 2 (1 empty, 1 unreadable directory).";
        LOG.withWriter(
                new PrintWriter(output),
                () -> {
                    // Each path is visible before the final counts are available.
                    coverage.examined();
                    coverage.unreadableDirectory(
                            "private", new AccessDeniedException("/secret/path"));
                    coverage.skip("empty\nfile", Reason.EMPTY);
                    assertEquals(paths, output.toString().lines().toList());

                    // Strict mode raises the same diagnostic without logging a second warning.
                    var counts = coverage.counts();
                    verbose.report(counts, false);
                    var error = assertThrows(IOException.class, () -> verbose.report(counts, true));
                    assertEquals(message, error.getMessage());
                    return null;
                });

        // Only the accepted partial scan prints a warning.
        assertEquals(
                List.of("[WARN] " + message),
                output.toString().lines().skip(paths.size()).toList());
    }

    @Test
    void partialSummaryIncludesThePathHintWhenSkippedPathsAreHidden() {
        // Mix unreadable files and subdirectories to check both labels.
        var coverage = new ScanCoverage(Target.DIRECTORY);
        coverage.examined();
        coverage.unreadableDirectory("first", new IOException());
        coverage.unreadableDirectory("second", new IOException());
        coverage.unreadableFile("missing", new IOException());

        // List reasons in the documented order even when the directory failures came first.
        assertEquals(
                "Partial scan: examined 1 file; skipped 3 (1 unreadable, 2 unreadable directories)."
                        + " Use --show-skipped for paths.",
                failure(coverage));
    }

    @Test
    void summaryPluralizesCountsAndOmitsSkippedPathsByDefault() throws Exception {
        // Record routine skips in a different order from the summary.
        var coverage = new ScanCoverage(Target.DIRECTORY, reporter::skipped);
        var output = new StringWriter();
        LOG.withWriter(
                new PrintWriter(output),
                () -> {
                    for (int i = 0; i < 2; i++) {
                        coverage.examined();
                        coverage.skip("pipe" + i, Reason.SPECIAL);
                        coverage.skip("link" + i, Reason.SYMLINK);
                        coverage.pruned();
                    }
                    coverage.ignoredByPattern();
                    reporter.report(coverage.counts(), true);
                    return null;
                });

        // Successful scans have no hints even if entries were skipped.
        assertEquals(
                "[INFO] Examined 2 files; ignored 1; skipped 4 (2 symlinks, 2 special files); pruned 2 directories.",
                output.toString().strip());
    }

    @Nonnull
    private String failure(@Nonnull ScanCoverage coverage) {
        return assertThrows(IOException.class, () -> reporter.report(coverage.counts(), true))
                .getMessage();
    }
}
