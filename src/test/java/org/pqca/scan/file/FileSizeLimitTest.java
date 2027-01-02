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

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class FileSizeLimitTest {
    @ParameterizedTest
    @CsvSource({
        "1, 1, 1 byte",
        "1500B, 1500, 1500 bytes",
        "8KiB, 8192, 8 KiB",
        "10MiB, 10485760, 10 MiB",
        "256MiB, 268435456, 256 MiB"
    })
    void parsesBytesAndBinaryUnits(String value, long bytes, String label) {
        var limit = FileSizeLimit.parse(value);
        assertEquals(bytes, limit.bytes());
        assertEquals(label, limit.label());
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "",
                "0",
                "-1",
                "1.5MiB",
                "10MB",
                "10 MiB",
                "1GiB",
                "268435457",
                "257MiB",
                "9223372036854775807MiB",
                "99999999999999999999"
            })
    void rejectsInvalidAndOutOfRangeSizes(String value) {
        assertThrows(IllegalArgumentException.class, () -> FileSizeLimit.parse(value));
    }

    @Test
    void acceptsOneByteThroughTheLimit() {
        var limit = FileSizeLimit.DEFAULT;
        assertEquals(4L * 1024 * 1024, limit.bytes());
        assertFalse(limit.accepts(0));
        assertTrue(limit.accepts(1));
        assertTrue(limit.accepts(limit.bytes()));
        assertFalse(limit.accepts(limit.bytes() + 1));
    }
}
