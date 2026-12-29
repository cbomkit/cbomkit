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

import jakarta.annotation.Nonnull;

/**
 * Bounds on one archive file and everything nested in it.
 *
 * @param depth levels of archives, counting the file itself
 * @param entries entries across all levels
 * @param bytes declared uncompressed size across all levels
 * @param metadata size of the central directory records across all levels
 * @param ratio uncompressed to compressed size of one entry
 * @param ratioFloor entries up to this size may have any ratio
 */
record ArchiveLimits(
        int depth, long entries, long bytes, long metadata, long ratio, long ratioFloor) {
    @Nonnull
    static final ArchiveLimits DEFAULT =
            new ArchiveLimits(5, 100_000, 1L << 30, 32L << 20, 100, 1L << 20);

    /** Whether an entry inflates to more than the allowed multiple of its compressed size. */
    boolean exceedsRatio(long size, long compressedSize) {
        // Divide instead of multiplying, so no declared size can overflow.
        return size > ratioFloor && (size - 1) / ratio >= Math.max(1, compressedSize);
    }
}
