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

import com.ibm.output.cyclondx.CBOMOptions;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.pqca.scan.file.ScanCoverage;

/**
 * @param properties report properties without credentials or scanned content
 * @param tools additional tools in report order, excluding CBOMkit
 * @param coverage file counts for the caller, or {@code null} if the scanner does not measure them
 */
public record ScanMetadata(
        @Nonnull Map<String, String> properties,
        @Nonnull List<CBOMOptions.Tool> tools,
        @Nullable ScanCoverage.Counts coverage) {
    @Nonnull public static final ScanMetadata EMPTY = new ScanMetadata(Map.of(), List.of(), null);

    public ScanMetadata {
        // Preserve the scanner's order even if it reuses its collections after returning.
        properties = Collections.unmodifiableMap(new LinkedHashMap<>(properties));
        tools = List.copyOf(tools);
    }
}
