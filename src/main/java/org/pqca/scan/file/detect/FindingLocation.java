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
import jakarta.annotation.Nullable;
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

    /** Zero-based byte offsets in the original input, with an exclusive end. */
    record ByteRange(int start, int end) {
        public ByteRange {
            if (start < 0 || end < start) {
                throw new IllegalArgumentException("Invalid byte range: " + start + ".." + end);
            }
        }

        boolean contains(@Nonnull ByteRange other) {
            return start <= other.start && other.end <= end;
        }
    }

    /**
     * Supporting ranges may precede the primary one in the file. The column is zero-based. When
     * known, primaryBytes are the exact bytes of the primary value, such as a credential's captured
     * value. A key or certificate with primaryBytes occupies only that part of its lines, as in
     * minified JSON.
     */
    record LineRanges(@Nonnull List<LineRange> ranges, int column, @Nullable ByteRange primaryBytes)
            implements FindingLocation {
        public LineRanges(@Nonnull List<LineRange> ranges, int column) {
            this(ranges, column, null);
        }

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
            return new LineRanges(ranges, column, primaryBytes);
        }

        @Nonnull
        public LineRanges withPrimaryBytes(int start, int end) {
            return new LineRanges(ranges, column, new ByteRange(start, end));
        }

        /** Sharing a line alone cannot establish that one value contains another. */
        boolean containsPrimaryBytes(@Nonnull LineRanges other) {
            return primaryBytes != null
                    && other.primaryBytes != null
                    && primaryBytes.contains(other.primaryBytes);
        }

        /** Whether the primary value has known bytes, all of them marked. */
        boolean primaryBytesWithin(@Nonnull BitSet bytes) {
            return primaryBytes != null
                    && primaryBytes.start < primaryBytes.end
                    && bytes.nextClearBit(primaryBytes.start) >= primaryBytes.end;
        }

        void markPrimaryBytes(@Nonnull BitSet bytes) {
            if (primaryBytes != null) {
                bytes.set(primaryBytes.start, primaryBytes.end);
            }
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
