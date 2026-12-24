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
package org.pqca.eval;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class FindingTest {
    @Test
    void evidenceIsAnImmutableSnapshotInReportOrder() {
        // Use mutable collections as supplied by the inventory reader.
        var occurrence = new LinkedHashMap<String, Object>();
        occurrence.put("location", "Library.java");
        occurrence.put("line", 7L);
        var evidence = new ArrayList<Map<String, Object>>();
        evidence.add(occurrence);
        var finding = new Finding("check", "warning", null, "Review", "lib", "Library", evidence);

        // Neither the source collections nor a caller can change the published evidence.
        occurrence.clear();
        evidence.clear();
        var saved = finding.occurrences().getFirst();
        assertEquals(List.of("location", "line"), List.copyOf(saved.keySet()));
        assertEquals(Map.of("location", "Library.java", "line", 7L), saved);
        assertThrows(UnsupportedOperationException.class, saved::clear);
        assertThrows(UnsupportedOperationException.class, finding.occurrences()::clear);
    }

    @Test
    void directConstructionRejectsInvalidDecisions() {
        assertThrows(
                IllegalArgumentException.class,
                () -> new Finding("check", "ignored", null, "Review", "lib", "Library", List.of()));
        assertThrows(
                IllegalArgumentException.class,
                () -> new Finding("check", "info", " ", "Review", "lib", "Library", List.of()));
        assertThrows(
                IllegalArgumentException.class,
                () -> new Finding("check", "info", null, "Review", "", "Library", List.of()));
    }
}
