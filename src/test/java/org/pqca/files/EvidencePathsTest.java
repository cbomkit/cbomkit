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

import java.nio.file.Path;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class EvidencePathsTest {
    @ParameterizedTest
    @CsvSource({
        // Valid UTF-8 stays as it is, including U+FFFD and text that looks like an escape.
        "612f622e637274, a/b.crt",
        "efbfbd2e637274, \uFFFD.crt",
        "2545382e637274, %E8.crt",
        "e82e637274, ./%E8.crt",
        "e92e637274, ./%E9.crt",
        "64e92f3130302520e82e637274, ./d%E9/100%25 %E8.crt",
        // Truncated sequences and encoded surrogates are not UTF-8 either.
        "e282, ./%E2%82",
        "eda080, ./%ED%A0%80"
    })
    void escapesOnlyPathsThatAreNotUtf8(String hex, String expected) {
        assertEquals(expected, EvidencePaths.decode(HexFormat.of().parseHex(hex)));
    }

    @Test
    void keepsValidNamesOnEveryPlatform() {
        Path root = Path.of("root").toAbsolutePath();
        String name = "\u00e9 %41 \uFFFD.crt";
        assertEquals(
                "dir/" + name, EvidencePaths.relative(root, root.resolve("dir").resolve(name)));
        assertEquals("a/b", EvidencePaths.unmarked("a/b"));
        assertEquals("%E8.crt", EvidencePaths.unmarked("./%E8.crt"));
    }
}
