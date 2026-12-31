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
package org.pqca;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.*;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.archivers.tar.TarConstants;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ScanCoverageIT {
    private static final Path CERTIFICATE =
            Path.of("src/test/resources/fixtures/ec-certificate.pem");

    @TempDir Path temp;

    @ParameterizedTest
    @ValueSource(strings = {"dir", "image"})
    void fullyFilteredTargetFails(String kind) throws Exception {
        Path root = target(kind, Map.of("skip.txt", "text".getBytes()));
        String err = scan(kind, root, 1, "--ignore", "*.txt");
        String hint = kind.equals("dir") ? "Check --ignore and .cbomkitignore." : "Check --ignore.";
        assertTrue(
                err.stripTrailing().endsWith("[ERROR] No files examined: ignored 1. " + hint), err);
    }

    @Test
    void inaccessibleRootNamesTheDirectory() throws Exception {
        Path root = target("dir", Map.of());
        assumeTrue(Files.getFileStore(root).supportsFileAttributeView("posix"));
        var permissions = Files.getPosixFilePermissions(root);
        try {
            Files.setPosixFilePermissions(root, Set.of());
            assumeFalse(Files.isReadable(root));
            String err = scan("dir", root, 1);
            assertTrue(err.contains("[ERROR] .: permission denied"), err);
            assertFalse(err.contains(".cbomkitignore"), err);
        } finally {
            Files.setPosixFilePermissions(root, permissions);
        }
    }

    @Test
    void ignoreFileAndLinkCycleDoNotCountAsScannedFiles() throws Exception {
        Path root = target("dir", Map.of(".cbomkitignore", "ignored/".getBytes()));
        Files.createDirectory(root.resolve("ignored"));
        Files.writeString(root.resolve("ignored/data"), "private");
        assertTrue(scan("dir", root, 1).contains("pruned 1 directory"));
        Files.createSymbolicLink(root.resolve("cycle"), Path.of("cycle"));
        String err = scan("dir", root, 1, "--show-skipped");
        assertTrue(err.contains("cycle") && err.contains("symlink"), err);
    }

    @Test
    void readableCleanFileSucceeds() throws Exception {
        Path root = target("dir", Map.of("plain.txt", "hello".getBytes()));
        String err = scan("dir", root, 0);
        assertTrue(err.contains("Examined 1 file."), err);
        assertTrue(Files.isRegularFile(temp.resolve("report.json")));
    }

    @Test
    void unreadableDirectoryCanBeAcceptedRejectedOrPruned() throws Exception {
        Path root = target("dir", Map.of("visible", "text".getBytes()));
        Path hidden = Files.createDirectory(root.resolve("private"));
        assumeTrue(Files.getFileStore(root).supportsFileAttributeView("posix"));
        var permissions = Files.getPosixFilePermissions(hidden);
        try {
            Files.setPosixFilePermissions(hidden, Set.of());
            assumeFalse(Files.isReadable(hidden));
            String warning = scan("dir", root, 0, "--ignore", "priv*");
            assertTrue(
                    warning.contains(
                            "[WARN] Partial scan: examined 1 file; skipped 1 (1 unreadable directory)."),
                    warning);
            Path report = Files.writeString(temp.resolve("report.json"), "previous");
            String strict = scan("dir", root, 1, "--fail-on-partial", "--show-skipped");
            assertEquals(
                    List.of(
                            "[INFO] Skipped private: permission denied",
                            "[ERROR] Partial scan: examined 1 file; skipped 1 (1 unreadable directory)."),
                    strict.lines().toList());
            assertEquals("previous", Files.readString(report));
            String pruned = scan("dir", root, 0, "--ignore", "private/", "--fail-on-partial");
            assertTrue(pruned.contains("Examined 1 file; pruned 1 directory."), pruned);
        } finally {
            Files.setPosixFilePermissions(hidden, permissions);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"dir", "image"})
    void vulnerableTargetsHaveFindingsAndCleanTargetsDoNot(String kind) throws Exception {
        byte[] certificate = Files.readAllBytes(CERTIFICATE);
        Path vulnerable =
                target(kind, Map.of("server.crt", certificate, "notes.txt", "hello".getBytes()));
        assertTrue(scan(kind, vulnerable, 0).contains("Examined 2 files."));
        assertFalse(components().isEmpty());
        evaluate(3);

        // The same target without the certificate must pass the same policy.
        Path clean = Files.move(vulnerable, temp.resolve("vulnerable")).resolveSibling("root");
        target(kind, Map.of("notes.txt", "hello".getBytes()));
        assertTrue(scan(kind, clean, 0).contains("Examined 1 file."));
        assertTrue(components().isEmpty());
        evaluate(0);
    }

    @Test
    void unreadableVulnerableDirectoryOnlyPassesAsPartial() throws Exception {
        Path root = target("dir", Map.of("notes.txt", "hello".getBytes()));
        Path hidden = Files.createDirectory(root.resolve("certs"));
        Files.copy(CERTIFICATE, hidden.resolve("server.crt"));
        assumeTrue(Files.getFileStore(root).supportsFileAttributeView("posix"));
        var permissions = Files.getPosixFilePermissions(hidden);
        try {
            Files.setPosixFilePermissions(hidden, Set.of());
            assumeFalse(Files.isReadable(hidden));

            // The report has no findings, so the warning is the only sign of the missed files.
            assertTrue(scan("dir", root, 0).contains("[WARN] Partial scan: examined 1 file;"));
            assertTrue(components().isEmpty());

            Files.writeString(temp.resolve("report.json"), "previous");
            assertTrue(scan("dir", root, 1, "--fail-on-partial").contains("[ERROR] Partial scan:"));
            assertEquals("previous", Files.readString(temp.resolve("report.json")));
        } finally {
            Files.setPosixFilePermissions(hidden, permissions);
        }
    }

    private JsonNode components() throws Exception {
        return ScanReports.JSON.readTree(temp.resolve("report.json").toFile()).path("components");
    }

    private void evaluate(int expected) {
        CommandResult.run(
                expected,
                "eval",
                temp.resolve("report.json").toString(),
                "--policy",
                Path.of("policies/quantum_safe.yaml").toString());
    }

    private String scan(String kind, Path root, int expected, String... options) throws Exception {
        var args =
                new ArrayList<>(
                        List.of(
                                PackagedCli.CLI.toString(),
                                "scan",
                                kind,
                                root.toString(),
                                "-o",
                                "report.json"));
        args.addAll(List.of(options));
        var builder =
                new ProcessBuilder(args)
                        .directory(temp.toFile())
                        .redirectError(temp.resolve("stderr").toFile())
                        .redirectOutput(temp.resolve("stdout").toFile());
        builder.environment().put("JAVA_HOME", System.getProperty("java.home"));
        var process = builder.start();
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            fail("Scan timed out");
        }
        String err = Files.readString(temp.resolve("stderr"));
        assertEquals(expected, process.exitValue(), err);
        assertEquals("", Files.readString(temp.resolve("stdout")));
        return err;
    }

    private Path target(String kind, Map<String, byte[]> files) throws Exception {
        Path root = temp.resolve("root");
        if (kind.equals("image")) {
            OciImages.write(root, files);
        } else {
            Files.createDirectory(root);
            for (var entry : files.entrySet()) {
                Files.write(root.resolve(entry.getKey()), entry.getValue());
            }
        }
        return root;
    }

    @ParameterizedTest
    @ValueSource(strings = {"dir", "image"})
    void noEligibleFilesPreserveReport(String kind) throws Exception {
        Path output = Files.writeString(temp.resolve("report.json"), "previous");
        Path root =
                target(
                        kind,
                        Map.of(
                                "zero",
                                new byte[0],
                                "big",
                                new byte[4194305],
                                "hidden",
                                "private-data".getBytes()));
        String err = scan(kind, root, 1, "--ignore", "hidden");
        assertTrue(err.contains("No files examined"), err);
        assertTrue(err.contains("ignored 1"), err);
        assertTrue(err.contains("skipped 2"), err);
        assertEquals("previous", Files.readString(output));
    }

    @ParameterizedTest
    @ValueSource(strings = {"dir", "image"})
    void routineSkipReportsReasonsOnRequest(String kind) throws Exception {
        Path root =
                target(
                        kind,
                        Map.of("ordinary", "private-data".getBytes(), "empty.txt", new byte[0]));
        String err = scan(kind, root, 0);
        assertTrue(err.contains("Examined 1 file") && err.contains("skipped 1"), err);
        assertFalse(err.contains("empty.txt"), err);
        err = scan(kind, root, 0, "--show-skipped", "--fail-on-partial");
        assertTrue(err.contains("[INFO] Skipped empty.txt: empty"), err);
        assertFalse(err.contains("private-data"));
        assertTrue(
                ScanReports.JSON
                        .readTree(temp.resolve("report.json").toFile())
                        .path("components")
                        .isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"dir", "image"})
    void emptyTargetFails(String kind) throws Exception {
        String err = scan(kind, target(kind, Map.of()), 1);
        String input = kind.equals("dir") ? "directory" : "image";
        assertTrue(
                err.stripTrailing()
                        .endsWith("[ERROR] No files examined: the " + input + " has no files."),
                err);
        assertFalse(Files.exists(temp.resolve("report.json")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"dir", "image"})
    void onlyDirectoryScansExcludeTheIgnoreFile(String kind) throws Exception {
        Path root = target(kind, Map.of(".cbomkitignore", "ignored/".getBytes()));
        if (kind.equals("image")) assertTrue(scan(kind, root, 0).contains("Examined 1 file."));
        else assertTrue(scan(kind, root, 1).contains("ignored 1"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"dir", "image"})
    void oversizedOnlyFails(String kind) throws Exception {
        Path root = target(kind, Map.of("large", new byte[4194305]));
        assertTrue(scan(kind, root, 1).contains("over 4 MiB"));
    }

    @Test
    void imageLinkCycleCannotProduceCleanReport() throws Exception {
        Path root = temp.resolve("layout");
        var bytes = new ByteArrayOutputStream();
        try (var tar = new TarArchiveOutputStream(bytes)) {
            var link = new TarArchiveEntry("cycle", TarConstants.LF_SYMLINK);
            link.setLinkName("cycle");
            tar.putArchiveEntry(link);
            tar.closeArchiveEntry();
        }
        OciImages.writeLayers(root, List.of(bytes.toByteArray()));
        assertTrue(scan("image", root, 1).contains("symlink"));
    }
}
