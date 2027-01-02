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

import java.io.IOException;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.pqca.scan.file.ScanCoverage.Counts;
import org.pqca.scan.file.ScanCoverage.Reason;
import org.pqca.scan.file.ScanCoverage.Target;

class ScanCoverageTest {
    @Test
    void countsAreIndependentOfLaterEvents() {
        // Take a snapshot before a new skip reason makes the scan partial.
        var coverage = new ScanCoverage(Target.DIRECTORY);
        coverage.examined();
        coverage.skip("empty", Reason.EMPTY);
        var first = coverage.counts();

        // Change an existing count and add a new one.
        coverage.skip("another", Reason.EMPTY);
        coverage.unreadableFile("missing", new IOException());
        var last = coverage.counts();
        assertEquals(3, last.skipped());
        assertEquals(Map.of(Reason.EMPTY, 2L, Reason.UNREADABLE, 1L), last.reasons());
        assertTrue(last.partial());

        // Neither the collector nor the caller can change the earlier snapshot.
        assertEquals(Map.of(Reason.EMPTY, 1L), first.reasons());
        assertFalse(first.partial());
        assertThrows(UnsupportedOperationException.class, () -> first.reasons().clear());
    }

    @Test
    void automaticExclusionsAndPatternMatchesShareOnlyTheIgnoredCount() {
        // The report and ignore file are excluded independently of the user's patterns.
        var coverage = new ScanCoverage(Target.DIRECTORY);
        coverage.excludedScanFile();
        assertEquals(1, coverage.counts().ignored());
        assertFalse(coverage.counts().matchedIgnorePattern());

        // An automatic exclusion must preserve an earlier pattern match.
        coverage.ignoredByPattern();
        coverage.excludedScanFile();
        var counts = coverage.counts();
        assertEquals(3, counts.ignored());
        assertTrue(counts.matchedIgnorePattern());
    }

    @Test
    void prunedDirectoriesMatchAPatternWithoutCountingUnseenFiles() {
        // No files in the subtree reach the scan.
        var coverage = new ScanCoverage(Target.DIRECTORY);
        coverage.pruned();

        // Only the directory and the pattern match are known.
        var counts = coverage.counts();
        assertTrue(counts.matchedIgnorePattern());
        assertEquals(1, counts.pruned());
        assertEquals(0, counts.ignored());
        assertEquals(0, counts.skipped());
    }

    @Test
    void routineSkipsNeverMakeAScanPartial() {
        // With no examined file, even a scan with only routine skips fails.
        var coverage = new ScanCoverage(Target.IMAGE);
        coverage.skip("link", Reason.SYMLINK);
        coverage.skip("pipe", Reason.SPECIAL);
        coverage.skip("zero", Reason.EMPTY);
        coverage.skip("large", Reason.LARGE);
        var skippedOnly = coverage.counts();
        assertEquals(4, skippedOnly.skipped());
        assertFalse(skippedOnly.partial());
        assertTrue(skippedOnly.fails(false));
        assertTrue(skippedOnly.fails(true));

        // One examined file suffices in both modes.
        coverage.examined();
        var counts = coverage.counts();
        assertFalse(counts.fails(false));
        assertFalse(counts.fails(true));
    }

    @Test
    void zeroUnreadableCountsDoNotMakeAScanPartial() {
        var reasons = Map.of(Reason.UNREADABLE, 0L, Reason.UNREADABLE_DIRECTORY, 0L);
        var counts = new Counts(Target.DIRECTORY, 1, 0, 0, reasons, false, FileSizeLimit.DEFAULT);

        // A plugin can supply zeroes instead of omitting unused reasons.
        assertEquals(0, counts.skipped());
        assertFalse(counts.partial());
        assertFalse(counts.fails(true));
    }

    @Test
    void partialCoverageCanOnlyPassWithAnExaminedFileAndStrictModeOff() {
        // An unreadable subtree alone always fails.
        var coverage = new ScanCoverage(Target.DIRECTORY);
        coverage.unreadableDirectory("private", new IOException());
        var empty = coverage.counts();
        assertTrue(empty.partial());
        assertTrue(empty.fails(false));
        assertTrue(empty.fails(true));

        // Once a file is examined the decision depends on --fail-on-partial.
        coverage.examined();
        var counts = coverage.counts();
        assertTrue(counts.partial());
        assertFalse(counts.fails(false));
        assertTrue(counts.fails(true));
    }
}
