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
import org.pqca.scan.file.detect.parsing.ArmoredBlocks.Block;

class ArmoredBlocksTest {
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
        var blocks = ArmoredBlocks.inText(file);
        assertSame(blocks, ArmoredBlocks.inText(file));
        assertFalse(blocks.toString().contains("abc"));
        assertFalse(blocks.toString().contains("def"));
        assertEquals(
                List.of(
                        new Block("EXAMPLE", first, FindingLocation.lines(2, 4).atColumn(2)),
                        new Block("OTHER", second, FindingLocation.line(5).atColumn(7))),
                blocks);
    }
}
