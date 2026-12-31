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
package org.pqca.scan;

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.output.cyclondx.CBOMOptions;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import org.junit.jupiter.api.Test;

class ScanMetadataTest {
    @Test
    void keepsTheScannersPropertiesAndToolsInOrder() {
        // A plugin can supply report metadata without measuring file coverage.
        var properties = new LinkedHashMap<String, String>();
        properties.put("version", "1");
        properties.put("date", "2026-01-01");
        var first = new CBOMOptions.Tool("Parser", "Example", "1");
        var second = new CBOMOptions.Tool("Analyzer", "Example", "2");
        var tools = new ArrayList<>(List.of(first, second));
        var metadata = new ScanMetadata(properties, tools, null);

        // Reusing the plugin's collections must leave the previous result intact.
        properties.clear();
        tools.clear();
        assertEquals(List.of("version", "date"), List.copyOf(metadata.properties().keySet()));
        assertEquals(List.of(first, second), metadata.tools());
        assertNull(metadata.coverage());
        assertThrows(UnsupportedOperationException.class, metadata.properties()::clear);
        assertThrows(UnsupportedOperationException.class, metadata.tools()::clear);
    }
}
