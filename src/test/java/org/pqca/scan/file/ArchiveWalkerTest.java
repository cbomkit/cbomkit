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

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.ibm.mapper.model.INode;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.pqca.files.IgnorePatterns;
import org.pqca.files.ScanFile;
import org.pqca.scan.file.detect.DetectorChain;
import org.pqca.scan.file.detect.FileAnalyzer;

class ArchiveWalkerTest {
    @TempDir Path temp;

    private static byte[] zip(String name, byte[] content) throws IOException {
        var bytes = new ByteArrayOutputStream();
        try (var zip = new ZipOutputStream(bytes)) {
            zip.putNextEntry(new ZipEntry(name));
            zip.write(content);
            zip.closeEntry();
        }
        return bytes.toByteArray();
    }

    /** The number of files that reach the detectors, counting the archive file itself. */
    private int analyzed(ArchiveWalker.Limits limits) throws IOException {
        var inner = zip("a.txt", "text".getBytes(StandardCharsets.US_ASCII));
        Path file = Files.write(temp.resolve("outer.zip"), zip("inner.zip", inner));
        var seen = new ArrayList<String>();
        var detectors = new DetectorChain(List.of((content, context) -> seen.add(content.path())));
        var analyzer =
                new FileAnalyzer(
                        detectors,
                        new DetectorChain(List.of()),
                        List.of(),
                        (List<INode> nodes) -> {});
        new ArchiveWalker(analyzer, IgnorePatterns.NONE, limits)
                .visit(new ScanFile("outer.zip", file));
        return seen.size();
    }

    @Test
    void readsEveryLevelWithinTheLimits() throws IOException {
        assertEquals(3, analyzed(ArchiveWalker.Limits.DEFAULT));
    }

    @ParameterizedTest
    @CsvSource({"1, 100, 1000000, 1", "5, 0, 1000000, 1", "5, 1, 1000000, 2", "5, 100, 10, 1"})
    void stopsAtEachLimit(int depth, long entries, long bytes, int expected) throws IOException {
        assertEquals(expected, analyzed(new ArchiveWalker.Limits(depth, entries, bytes, 100, 100)));
    }
}
