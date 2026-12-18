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

import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.archivers.tar.TarConstants;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

class ScanCoverageIT {
    @TempDir Path temp;

    @ParameterizedTest
    @ValueSource(strings = {"dir", "image"})
    void fullyFilteredTargetFails(String kind) throws Exception {
        Path root = target(kind, Map.of("skip.txt", "text".getBytes()));
        String err = scan(kind, root, 1, "--ignore", "*.txt");
        assertTrue(err.contains("ignored=1"), err);
    }

    @Test
    void ignoreFileAndLinkCycleDoNotCountAsScannedFiles() throws Exception {
        Path root = target("dir", Map.of(".cbomkitignore", "ignored/".getBytes()));
        Files.createDirectory(root.resolve("ignored"));
        Files.writeString(root.resolve("ignored/data"), "private");
        assertTrue(scan("dir", root, 1).contains("ignored directories=1"));
        Files.createSymbolicLink(root.resolve("cycle"), Path.of("cycle"));
        String err = scan("dir", root, 1, "--show-skipped");
        assertTrue(err.contains("cycle") && err.contains("link or special file"), err);
    }

    @Test
    void readableCleanFileSucceeds() throws Exception {
        Path root = target("dir", Map.of("plain.txt", "hello".getBytes()));
        String err = scan("dir", root, 0);
        assertTrue(err.contains("examined=1, ignored=0, skipped=0"), err);
        assertTrue(Files.isRegularFile(temp.resolve("report.json")));
    }

    private String scan(String kind, Path root, int expected, String... options) throws Exception {
        var args = new ArrayList<>(List.of(PackagedCli.CLI.toString(), "scan", kind,
                root.toString(), "-o", "report.json"));
        args.addAll(List.of(options));
        var builder = new ProcessBuilder(args).directory(temp.toFile())
                .redirectError(temp.resolve("stderr").toFile()).redirectOutput(ProcessBuilder.Redirect.DISCARD);
        builder.environment().put("JAVA_HOME", System.getProperty("java.home"));
        var process = builder.start();
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            fail("Scan timed out");
        }
        String err = Files.readString(temp.resolve("stderr"));
        assertEquals(expected, process.exitValue(), err);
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
        Path root = target(kind, Map.of("zero", new byte[0], "big", new byte[4194305],
                "hidden", "private-data".getBytes()));
        String err = scan(kind, root, 1, "--ignore", "hidden");
        assertTrue(err.contains("No eligible files examined"), err);
        assertTrue(err.contains("ignored=1"), err);
        assertTrue(err.contains("skipped=2"), err);
        assertEquals("previous", Files.readString(output));
    }

    @ParameterizedTest
    @ValueSource(strings = {"dir", "image"})
    void partialCleanScanReportsReasonsOnRequest(String kind) throws Exception {
        Path root = target(kind, Map.of("ordinary", "private-data".getBytes(), "empty.txt", new byte[0]));
        String err = scan(kind, root, 0);
        assertTrue(err.contains("examined=1") && err.contains("skipped=1"), err);
        assertFalse(err.contains("empty.txt"), err);
        err = scan(kind, root, 0, "--show-skipped");
        assertTrue(err.contains("empty.txt") && err.contains("zero bytes"), err);
        assertFalse(err.contains("private-data"));
        assertTrue(ScanReports.JSON.readTree(temp.resolve("report.json").toFile()).path("components").isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"dir", "image"})
    void emptyTargetFails(String kind) throws Exception {
        assertTrue(scan(kind, target(kind, Map.of()), 1).contains("No eligible files examined"));
        assertFalse(Files.exists(temp.resolve("report.json")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"dir", "image"})
    void ignoreFileAloneIsNotEvidenceOfCoverage(String kind) throws Exception {
        Path root = target(kind, Map.of(".cbomkitignore", "ignored/".getBytes()));
        assertTrue(scan(kind, root, 1).contains("ignored=1"));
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
        assertTrue(scan("image", root, 1).contains("link or special file"));
    }
}
