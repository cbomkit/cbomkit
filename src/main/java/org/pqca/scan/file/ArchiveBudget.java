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
import jakarta.annotation.Nullable;
import java.util.List;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;

/** What is left of the limits for the archive file being walked. */
final class ArchiveBudget {
    @Nonnull private final ArchiveLimits limits;
    private long entries;
    private long bytes;
    private long metadata;

    ArchiveBudget(@Nonnull ArchiveLimits limits) {
        this.limits = limits;
        entries = limits.entries();
        bytes = limits.bytes();
        metadata = limits.metadata();
    }

    long entries() {
        return entries;
    }

    long metadata() {
        return metadata;
    }

    /** Charges an archive's central directory, or returns why it does not fit. */
    @Nullable String chargeDirectory(@Nonnull ZipDirectory.Size directory) {
        if (directory.records() > entries) {
            return "more than " + limits.entries() + " entries, with nested archives";
        }
        if (directory.bytes() > metadata) {
            return "entry metadata over " + limits.metadata() + " bytes, with nested archives";
        }
        entries -= directory.records();
        metadata -= directory.bytes();
        return null;
    }

    /** Charges the declared size of all entries, or returns why they do not fit. */
    @Nullable String chargeContents(@Nonnull List<ZipArchiveEntry> contents) {
        long left = bytes;
        for (ZipArchiveEntry entry : contents) {
            long size = Math.max(0, entry.getSize());
            if (size > left) {
                return "uncompressed size over " + limits.bytes() + " bytes, with nested archives";
            }
            left -= size;
        }
        bytes = left;
        return null;
    }
}
