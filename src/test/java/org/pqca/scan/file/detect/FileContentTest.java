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
package org.pqca.scan.file.detect;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.channels.Channels;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.apache.commons.compress.utils.SeekableInMemoryByteChannel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class FileContentTest {
    @Test
    void scannableSizesRangeFromOneByteThroughFourMiB() {
        long limit = 4L * 1024 * 1024;
        assertFalse(FileContent.isScannableSize(0));
        assertTrue(FileContent.isScannableSize(1));
        assertTrue(FileContent.isScannableSize(limit));
        assertFalse(FileContent.isScannableSize(limit + 1));
    }

    @ParameterizedTest
    @CsvSource({"1, 3, 3", "4194304, 4194306, 4194305"})
    void readsPastTheInitialSizeUpToOneByteOverTheLimit(int initial, int actual, int expected)
            throws IOException {
        // Model a file that grew between the channel's size check and its first read.
        var channel =
                new SeekableInMemoryByteChannel(actual) {
                    @Override
                    public long size() {
                        return initial;
                    }
                };

        // Read all eligible bytes, but stop as soon as an oversized file is identified.
        try (var input = Channels.newInputStream(channel)) {
            assertEquals(expected, FileContent.readBounded(input).length);
            assertEquals(expected, channel.position());
        }
    }

    @Test
    void locationsKeepTheMarkerOfAnEscapedFileName() {
        var file = FileContent.ofText("./%E8.crt", "x\n");
        assertEquals("./%E8.crt", file.location().filePath());
        assertEquals("./%E8.crt", file.location(1).filePath());
    }

    @Test
    void textLocationsCarryALineAndBinaryLocationsOnlyAPath() {
        FileContent text = FileContent.ofText("etc/a.pem", "x\n");
        assertEquals(3, text.location(3).lineNumber());
        assertEquals(0, text.location(3).offSet());

        FileContent binary = FileContent.ofBytes("etc/a.der", new byte[] {0x30, 0x00});
        assertTrue(binary.text().isEmpty());
        assertNull(binary.location().lineNumber());
        assertNull(binary.location().offSet());
    }

    @Test
    void embeddedLocationsReferToTheFieldWhileParsingStaysLocal() {
        // The parent and its decoded field have independent text and line numbers.
        var parent = FileContent.ofText("secret.yaml", "kind: Secret\ndata:\n  value: YQpi\n");
        var field = FindingLocation.line(3).atColumn(9);
        var content = parent.embedded("a\nb".getBytes(StandardCharsets.UTF_8), field);
        assertEquals(parent.path(), content.path());
        assertEquals(2, content.lineAt(2));
        assertEquals(List.of("a", "b"), content.lines());

        // Both whole-input and line-based evidence identify the encoded scalar.
        var evidence = parent.location(field);
        assertEquals(evidence, content.location());
        assertEquals(evidence, content.location(FindingLocation.lines(1, 2).atColumn(1)));
        assertEquals(9, evidence.offSet());
        assertEquals(1, parent.location(1).lineNumber());
    }

    @Test
    void nulBytesAndInvalidUtf8AreBinary() {
        assertTrue(FileContent.ofBytes("a", new byte[] {'a', 0, 'b'}).text().isEmpty());
        assertTrue(
                FileContent.ofBytes("a", "café".getBytes(StandardCharsets.ISO_8859_1))
                        .text()
                        .isEmpty());
        assertEquals(
                "café",
                FileContent.ofBytes("a", "café".getBytes(StandardCharsets.UTF_8))
                        .text()
                        .orElseThrow());
    }

    @Test
    void lineAtCountsLineFeeds() {
        FileContent file = FileContent.ofText("a", "one\ntwo\n\nfour");
        assertEquals(
                List.of(1, 1, 2, 3, 4),
                List.of(
                        file.lineAt(0),
                        file.lineAt(3),
                        file.lineAt(4),
                        file.lineAt(8),
                        file.lineAt(9)));
    }

    @Test
    void spansKeepTheirLinesAndColumnAndCountUtf8Bytes() {
        // A two-byte character before the value and a four-byte one inside it shift its bytes.
        String text = "é {\"a\":\n\"😀\"}\nnext";
        FileContent file = FileContent.ofText("a.json", text);
        int start = text.indexOf('{');
        int end = text.indexOf('}') + 1;
        var span = file.span(start, end);
        assertEquals(LineRange.of(1, 2), span.primary());
        assertEquals(2, span.column());
        byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
        String prefix = text.substring(0, start);
        int first = prefix.getBytes(StandardCharsets.UTF_8).length;
        assertEquals(new FindingLocation.ByteRange(first, first + 13), span.primaryBytes());
        assertEquals('{', utf8[span.primaryBytes().start()]);
        assertEquals('}', utf8[span.primaryBytes().end() - 1]);

        // An empty span marks a position without covering any bytes.
        var empty = file.span(start, start);
        assertEquals(LineRange.of(1, 1), empty.primary());
        assertEquals(new FindingLocation.ByteRange(first, first), empty.primaryBytes());
    }

    @Test
    void lowerCaseNameIsTheLastPathSegment() {
        assertEquals("openssl.cnf", FileContent.ofText("etc/SSL/OpenSSL.cnf", "").lowerCaseName());
    }
}
