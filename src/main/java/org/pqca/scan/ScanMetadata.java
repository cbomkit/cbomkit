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
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Report properties and tools supplied by a scanner. */
@FunctionalInterface
public interface ScanMetadata {
    @Nonnull ScanMetadata EMPTY = Map::of;

    /** Omit unknown values and keep credentials and scanned content out of the report. */
    @Nonnull
    Map<String, String> properties();

    /** Additional tools in report order. The CLI already identifies CBOMkit. */
    @Nonnull
    default List<CBOMOptions.Tool> tools() {
        return List.of();
    }

    /** Capture the scanner's properties and tools in the order it supplied them. */
    @Nonnull
    static ScanMetadata of(
            @Nonnull Map<String, String> properties, @Nonnull List<CBOMOptions.Tool> tools) {
        record Metadata(
                @Nonnull Map<String, String> properties, @Nonnull List<CBOMOptions.Tool> tools)
                implements ScanMetadata {}

        return new Metadata(
                Collections.unmodifiableMap(new LinkedHashMap<>(properties)), List.copyOf(tools));
    }
}
