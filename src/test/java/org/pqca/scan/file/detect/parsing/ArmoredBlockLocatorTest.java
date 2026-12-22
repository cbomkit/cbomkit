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
package org.pqca.scan.file.detect.parsing;

import static org.junit.jupiter.api.Assertions.*;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.parsing.ArmoredBlockLocator.Block;

class ArmoredBlockLocatorTest {
    @Test
    void cachesCompleteBlocksWithoutInterpretingTheirLabels() {
        // An incomplete block must leave later headers available to every detector.
        String first = "-----BEGIN EXAMPLE-----\nabc\n-----END EXAMPLE-----\n";
        String second = "-----BEGIN OTHER-----\ndef\n-----END OTHER-----";
        var file =
                FileContent.ofText(
                        "keys",
                        "-----BEGIN INCOMPLETE-----\n"
                                + first.indent(2)
                                + "value: "
                                + second.replace("\n", "\\n"));

        // Preserve the original locations after removing indentation and escapes.
        var blocks = ArmoredBlockLocator.inText(file);
        assertSame(blocks, ArmoredBlockLocator.inText(file));
        assertFalse(blocks.toString().contains("abc"));
        assertFalse(blocks.toString().contains("def"));
        assertEquals(
                List.of(
                        new Block("EXAMPLE", first, FindingLocation.lines(2, 4).atColumn(2)),
                        new Block("OTHER", second, FindingLocation.line(5).atColumn(7))),
                blocks);
    }

    @Test
    void escapedBlockInterruptsAnUnfinishedMultilineBlock() {
        // The old footer must not close a block around the escaped value.
        String text =
                """
                -----BEGIN OUTER-----
                key: "-----BEGIN FIRST-----\\nabc\\n-----END FIRST-----"
                -----END OUTER-----
                  -----BEGIN SECOND-----
                    def
                  -----END SECOND-----
                """;
        var file = FileContent.ofText("keys", text.replace("\n", "\r\n"));

        // Preserve the original positions and normalize the indented block's lines.
        assertEquals(
                List.of(
                        new Block(
                                "FIRST",
                                "-----BEGIN FIRST-----\nabc\n-----END FIRST-----",
                                FindingLocation.line(2).atColumn(6)),
                        new Block(
                                "SECOND",
                                "-----BEGIN SECOND-----\ndef\n-----END SECOND-----\n",
                                FindingLocation.lines(4, 6).atColumn(2))),
                ArmoredBlockLocator.inText(file));
    }

    @Test
    void malformedLiteralsLeaveLaterBlocksOnTheSameLineAvailable() {
        // Include a missing footer, a mismatched label and an invalid JSON escape.
        String first = "-----BEGIN A-----\\r\\na\\/b\\r\\n-----END A-----";
        String second = "-----BEGIN B-----\\nc\\n-----END B-----";
        String line =
                String.join(
                        ", ",
                        "-----BEGIN A-----\\n",
                        "-----BEGIN A-----\\nx\\n-----END B-----",
                        "-----BEGIN A-----\\n\\q\\n-----END A-----",
                        first,
                        second);

        // Unescaping the first block must not shift the second header's column.
        var blocks = ArmoredBlockLocator.inText(FileContent.ofText("keys", line));
        assertEquals(
                List.of(
                        new Block(
                                "A",
                                "-----BEGIN A-----\r\na/b\r\n-----END A-----",
                                FindingLocation.line(1).atColumn(line.indexOf(first))),
                        new Block(
                                "B",
                                "-----BEGIN B-----\nc\n-----END B-----",
                                FindingLocation.line(1).atColumn(line.indexOf(second)))),
                blocks);
    }
}
