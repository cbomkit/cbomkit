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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.pqca.files.ScanFile;
import org.pqca.files.ignore.IgnorePatterns;
import org.pqca.scan.file.detect.FileContent;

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

    /** Reads small files and records the paths that reach analysis. */
    private static ArchiveWalker.ContentHandler handler(List<String> seen) {
        return new ArchiveWalker.ContentHandler() {
            @Override
            public Optional<FileContent> read(ScanFile file) throws IOException {
                return Optional.of(
                        FileContent.ofBytes(file.path(), Files.readAllBytes(file.contents())));
            }

            @Override
            public void accept(FileContent content) {
                seen.add(content.path());
            }

            @Override
            public void unreadable(ScanFile file, IOException error) {
                throw new AssertionError(error);
            }

            @Override
            public void ignored() {}
        };
    }

    /** The number of files that reach the handler, counting the archive file itself. */
    private int analyzed(ArchiveLimits limits) throws IOException {
        var inner = zip("a.txt", "text".getBytes(StandardCharsets.US_ASCII));
        Path file = Files.write(temp.resolve("outer.zip"), zip("inner.zip", inner));
        var seen = new ArrayList<String>();
        new ArchiveWalker(handler(seen), IgnorePatterns.NONE, limits, null)
                .visit(new ScanFile("outer.zip", file));
        return seen.size();
    }

    @Test
    void readsEveryLevelWithinTheLimits() throws IOException {
        assertEquals(3, analyzed(ArchiveLimits.DEFAULT));
    }

    @ParameterizedTest
    @CsvSource({
        "1, 100, 1000000, 1000, 1",
        "5, 0, 1000000, 1000, 1",
        "5, 1, 1000000, 1000, 2",
        "5, 100, 10, 1000, 1",
        "5, 100, 1000000, 10, 1",
        "5, 100, 1000000, 60, 2"
    })
    void stopsAtEachLimit(int depth, long entries, long bytes, long metadata, int expected)
            throws IOException {
        assertEquals(
                expected, analyzed(new ArchiveLimits(depth, entries, bytes, metadata, 100, 100)));
    }

    @Test
    void allowsExactlyTheCompressionRatio() {
        var limits = ArchiveLimits.DEFAULT;
        assertFalse(limits.exceedsRatio(1_202_700, 12_027));
        assertTrue(limits.exceedsRatio(1_202_701, 12_027));
        assertFalse(limits.exceedsRatio(Long.MAX_VALUE, Long.MAX_VALUE / 2));
    }

    @Test
    void stopsWhenNestedArchivesCannotBeCopied() throws IOException {
        var inner = zip("a.txt", "text".getBytes(StandardCharsets.US_ASCII));
        Path file = Files.write(temp.resolve("outer.zip"), zip("inner.zip", inner));
        var walker =
                new ArchiveWalker(
                        handler(new ArrayList<>()),
                        IgnorePatterns.NONE,
                        ArchiveLimits.DEFAULT,
                        temp.resolve("missing"));
        assertThrows(IOException.class, () -> walker.visit(new ScanFile("outer.zip", file)));
    }
}
