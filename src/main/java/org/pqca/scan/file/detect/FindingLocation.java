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
import java.util.List;

/** A whole input or one or more spans. The first span supplies the evidence position. */
public sealed interface FindingLocation {
    @Nonnull
    static FindingLocation wholeFile() {
        return WholeFile.INSTANCE;
    }

    @Nonnull
    static LineRanges line(int line) {
        return lines(line, line);
    }

    @Nonnull
    static LineRanges lines(int first, int last) {
        return ranges(LineRange.of(first, last));
    }

    @Nonnull
    static LineRanges ranges(@Nonnull LineRange... ranges) {
        return ranges(List.of(ranges));
    }

    @Nonnull
    static LineRanges ranges(@Nonnull List<LineRange> ranges) {
        return new LineRanges(ranges, 0);
    }

    boolean contains(int line);

    /** Whether this location includes any marked line. Bit indices are one-based line numbers. */
    boolean overlaps(@Nonnull BitSet lines);

    enum WholeFile implements FindingLocation {
        INSTANCE;

        @Override
        public boolean contains(int line) {
            return line > 0;
        }

        @Override
        public boolean overlaps(@Nonnull BitSet lines) {
            return !lines.isEmpty();
        }
    }

    /** Supporting ranges may precede the primary one in the file. The column is zero-based. */
    record LineRanges(@Nonnull List<LineRange> ranges, int column) implements FindingLocation {
        public LineRanges {
            ranges = List.copyOf(ranges);
            if (ranges.isEmpty() || column < 0) {
                throw new IllegalArgumentException(
                        "Expected a primary range and a nonnegative column");
            }
        }

        @Nonnull
        public LineRange primary() {
            return ranges.getFirst();
        }

        @Nonnull
        public LineRanges atColumn(int column) {
            return new LineRanges(ranges, column);
        }

        @Override
        public boolean contains(int line) {
            return ranges.stream().anyMatch(range -> range.first() <= line && line <= range.last());
        }

        @Override
        public boolean overlaps(@Nonnull BitSet lines) {
            return !lines.isEmpty() && ranges.stream().anyMatch(range -> range.overlaps(lines));
        }

        void markLines(@Nonnull BitSet lines) {
            for (var range : ranges) {
                lines.set(range.first(), range.last() + 1);
            }
        }
    }
}
