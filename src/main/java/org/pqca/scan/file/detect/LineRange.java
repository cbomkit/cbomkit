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

import jakarta.annotation.Nonnull;
import java.util.BitSet;

/** One contiguous span of a finding, with one-based, inclusive line numbers. */
public record LineRange(int first, int last) {
    public LineRange {
        // BitSet.set requires an exclusive end index.
        if (first < 1 || last < first || last == Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Invalid source lines: " + first + ".." + last);
        }
    }

    @Nonnull
    public static LineRange of(int first, int last) {
        return new LineRange(first, last);
    }

    boolean overlaps(@Nonnull BitSet lines) {
        // Most directives occupy a single line.
        if (first == last) {
            return lines.get(first);
        }

        // A continued header can be shared by many settings. Skip directly to the first match.
        int match = lines.nextSetBit(first);
        return match >= 0 && match <= last;
    }
}
