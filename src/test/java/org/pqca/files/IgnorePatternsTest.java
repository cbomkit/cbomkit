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

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class IgnorePatternsTest {
    @TempDir Path temp;

    // The paths of cbomkit-theia's TestFilteredFilesystem_ShouldIgnore.
    private static final List<String> PATHS =
            List.of(
                    "testdata/cert.pem",
                    "testdata/sub/file.txt",
                    "testdata_backup/file.txt",
                    "vendor/lib/file.go",
                    "file.tmp",
                    "some/path/file.tmp",
                    "secret.key",
                    "sub/secret.key",
                    "docs/manual.pdf",
                    "docs/intro/manual.pdf",
                    "pages/i/page.ts",
                    "pages/[id]/page.ts",
                    "certificates/cert.pem",
                    "src/main.go",
                    "file.txt");

    @Test
    void eachPatternIgnoresTheFilesTheiaIgnores() {
        // Pattern -> the paths it ignores; every other path must be kept.
        Map<String, List<String>> cases =
                Map.of(
                        "testdata/", List.of("testdata/cert.pem", "testdata/sub/file.txt"),
                        "vendor/", List.of("vendor/lib/file.go"),
                        "*.tmp", List.of("file.tmp", "some/path/file.tmp"),
                        "secret.key", List.of("secret.key", "sub/secret.key"),
                        "/secret.key", List.of("secret.key"),
                        "docs/**/*.pdf", List.of("docs/manual.pdf", "docs/intro/manual.pdf"),
                        // An unescaped [id] is a class that matches i or d.
                        "pages/[id]/", List.of("pages/i/page.ts"),
                        "pages/\\[id\\]/", List.of("pages/[id]/page.ts"));

        // Check positive and negative matches for every path in the fixture.
        cases.forEach((pattern, ignored) -> {
            IgnorePatterns patterns = IgnorePatterns.of(List.of(pattern));
            for (String path : PATHS) {
                assertEquals(
                        ignored.contains(path),
                        patterns.ignoresFile(path),
                        pattern + " on " + path);
            }
        });
    }

    @Test
    void theIssueExamplesAnchorAndPruneAsDocumented() {
        // Compare a root-relative directory with the same name at any depth.
        IgnorePatterns rootOnly = IgnorePatterns.of(List.of("testdata/"));
        assertTrue(rootOnly.ignoresFile("testdata/key.pem"));
        assertFalse(rootOnly.ignoresFile("src/testdata/key.pem"));

        IgnorePatterns anyDepth = IgnorePatterns.of(List.of("**/testdata/"));
        assertTrue(anyDepth.ignoresFile("testdata/key.pem"));
        assertTrue(anyDepth.ignoresFile("src/testdata/key.pem"));

        // A leading slash restricts a filename match to the scan root.
        IgnorePatterns pem = IgnorePatterns.of(List.of("*.pem"));
        assertTrue(pem.ignoresFile("a.pem"));
        assertTrue(pem.ignoresFile("deep/er/a.pem"));

        IgnorePatterns local = IgnorePatterns.of(List.of("/local.key"));
        assertTrue(local.ignoresFile("local.key"));
        assertFalse(local.ignoresFile("sub/local.key"));
    }

    @Test
    void onlyDirectoryPatternsPruneDirectories() {
        // As Theia's TestFilteredFilesystem_WalkDirOnlyPrunesDirPatterns.
        assertFalse(IgnorePatterns.of(List.of("*.tmp")).ignoresDirectory("cache.tmp"));
        assertTrue(IgnorePatterns.of(List.of("cache.tmp/")).ignoresDirectory("cache.tmp"));
        assertFalse(IgnorePatterns.of(List.of("docs/*")).ignoresDirectory("docs/sub"));
        assertTrue(IgnorePatterns.of(List.of("docs/")).ignoresDirectory("docs/sub"));
        assertFalse(IgnorePatterns.of(List.of("build")).ignoresDirectory("src/build"));
        assertTrue(IgnorePatterns.of(List.of("src/build/")).ignoresDirectory("src/build"));
        assertTrue(IgnorePatterns.of(List.of("vendor/**")).ignoresDirectory("vendor"));

        // The scan root itself is never pruned.
        assertFalse(IgnorePatterns.of(List.of("**")).ignoresDirectory(""));
    }

    @Test
    void imagePathsMatchWithOrWithoutALeadingSlash() {
        IgnorePatterns patterns = IgnorePatterns.of(List.of("etc/ssl/", "./local.key"));
        assertTrue(patterns.ignoresFile("/etc/ssl/certs/ca.pem"));
        assertTrue(patterns.ignoresFile("etc/ssl/certs/ca.pem"));
        assertTrue(patterns.ignoresFile("/local.key"));
    }

    @Test
    void commentsBlanksAndRepeatsAreSkippedAndInvalidPatternsRejected() {
        IgnorePatterns patterns = IgnorePatterns.of(List.of("# comment", "", "  *.tmp  ", "*.tmp"));
        assertTrue(patterns.ignoresFile("a.tmp"));
        assertTrue(IgnorePatterns.of(List.of("# only", " ")).isEmpty());

        var invalid =
                assertThrows(
                        IgnorePatterns.InvalidPatternException.class,
                        () -> IgnorePatterns.of(List.of("ok/", "[unclosed")));
        assertTrue(invalid.getMessage().contains("'[unclosed' in --ignore"));
    }

    @Test
    void everyRecordedTheiaVerdictIsReproduced() throws Exception {
        // Generated by running Theia's own matching code over hand-picked and random pairs.
        List<String> failures = new ArrayList<>();
        int checked = 0;
        try (var input =
                IgnorePatternsTest.class.getResourceAsStream("/ignore/theia-verdicts.tsv")) {
            assertNotNull(input, "Missing theia-verdicts.tsv");
            for (String line :
                    new String(input.readAllBytes(), StandardCharsets.UTF_8).split("\n")) {
                if (line.startsWith("#") || line.isEmpty()) {
                    continue;
                }
                String[] fields = line.split("\t", -1);
                IgnorePatterns patterns = IgnorePatterns.of(List.of(fields[0]));
                boolean ignored =
                        fields[2].equals("dir")
                                ? patterns.ignoresDirectory(fields[1])
                                : patterns.ignoresFile(fields[1]);
                if (ignored != Boolean.parseBoolean(fields[3])) {
                    failures.add(line);
                }
                checked++;
            }
        }

        // Check the fixture size as well as the individual verdicts.
        assertTrue(checked > 2000, "Only " + checked + " verdicts");
        assertEquals(List.of(), failures);
    }

    @Test
    void theIgnoreFileIsReadFromTheRootAndCombinedWithTheOptions() throws Exception {
        // Combine the root file with the caller's exclusion patterns.
        assertTrue(IgnorePatterns.fromFile(temp).isEmpty());
        Files.writeString(temp.resolve(IgnorePatterns.FILE_NAME), "# keys\nfixtures/\n");
        IgnorePatterns combined =
                IgnorePatterns.fromFile(temp).and(IgnorePatterns.of(List.of("*.tmp")));

        assertTrue(combined.ignoresFile("fixtures/key.pem"));
        assertTrue(combined.ignoresFile("a.tmp"));
        assertFalse(combined.ignoresFile("src/key.pem"));

        // Invalid file patterns should identify the source of the error.
        Files.writeString(temp.resolve(IgnorePatterns.FILE_NAME), "a{\n");
        var invalid =
                assertThrows(
                        IgnorePatterns.InvalidPatternException.class,
                        () -> IgnorePatterns.fromFile(temp));
        assertTrue(invalid.getMessage().contains(IgnorePatterns.FILE_NAME));
    }

    @Test
    void aWalkSkipsIgnoredDirectoriesAndFiles() throws Exception {
        // Create paths that exercise directory pruning and individual file exclusions.
        for (String file :
                List.of(
                        "src/main.go",
                        "testdata/cert.pem",
                        "vendor/lib.go",
                        "README.md",
                        "a.tmp")) {
            Path path = temp.resolve(file);
            Files.createDirectories(path.getParent());
            Files.writeString(path, "test");
        }

        // Apply the patterns during traversal and record only the surviving files.
        IgnorePatterns patterns = IgnorePatterns.of(List.of("testdata/", "vendor/", "*.tmp"));
        List<String> walked = new ArrayList<>();
        new DirectoryTree(temp, patterns.appliedTo(PathFilter.ALL))
                .forEach(file -> walked.add(file.path()));

        assertEquals(List.of("README.md", "src/main.go"), walked.stream().sorted().toList());

        // A tree without directories, such as an image, gives the same result.
        List<String> flat = new ArrayList<>();
        patterns.appliedTo(new DirectoryTree(temp, PathFilter.ALL))
                .forEach(file -> flat.add(file.path()));
        assertEquals(walked.stream().sorted().toList(), flat.stream().sorted().toList());
    }
}
