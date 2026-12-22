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

/** Where a finding occurs in the current input, before mapping it to an enclosing field. */
public sealed interface SourceRange {
    @Nonnull
    static SourceRange wholeFile() {
        return WholeFile.INSTANCE;
    }

    /** Both line numbers are one-based and inclusive. */
    @Nonnull
    static SourceRange lines(int first, int last) {
        return new Lines(first, last);
    }

    enum WholeFile implements SourceRange {
        INSTANCE
    }

    record Lines(int first, int last) implements SourceRange {
        public Lines {
            // Coverage uses the exclusive end of the range in a BitSet.
            if (first < 1 || last < first || last == Integer.MAX_VALUE) {
                throw new IllegalArgumentException("Invalid source lines: " + first + ".." + last);
            }
        }
    }
}
