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

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

class FileContentTest {
    @Test
    void parserResultsAreSharedOnlyWithinOneInput() {
        // A manifest and its decoded values can have the same source path.
        record Parsed(String text) {}
        FileContent first = FileContent.ofText("manifest", "first");
        FileContent second = FileContent.ofText("manifest", "second");

        // Reuse a parsed result only when the input and result type both match.
        var parsed = first.parse(Parsed.class, file -> new Parsed(file.text().orElseThrow()));
        assertSame(parsed, first.parse(Parsed.class, file -> fail("already parsed")));
        assertEquals("manifest", first.parse(String.class, FileContent::path));
        assertEquals(
                new Parsed("second"),
                second.parse(Parsed.class, file -> new Parsed(file.text().orElseThrow())));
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
    void lowerCaseNameIsTheLastPathSegment() {
        assertEquals("openssl.cnf", FileContent.ofText("etc/SSL/OpenSSL.cnf", "").lowerCaseName());
    }
}
