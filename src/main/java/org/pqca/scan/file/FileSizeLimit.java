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
import java.util.Locale;
import java.util.regex.Pattern;

/** The largest file, in bytes, that a directory or image scan reads. */
public record FileSizeLimit(long bytes) {
    private static final long KIB = 1024;
    private static final long MIB = 1024 * KIB;

    // Each file is held in memory, together with its decoded text and position indexes.
    private static final long MAX_BYTES = 256 * MIB;

    // Larger files are rarely configuration or key material and would dominate scan time.
    public static final FileSizeLimit DEFAULT = new FileSizeLimit(4 * MIB);

    private static final Pattern SIZE = Pattern.compile("([0-9]+)(B|KiB|MiB)?");

    public FileSizeLimit {
        if (bytes < 1 || bytes > MAX_BYTES) {
            throw new IllegalArgumentException("Expected a size from 1 byte to 256MiB");
        }
    }

    /** Parse a whole number of bytes, or one followed by B, KiB or MiB. */
    @Nonnull
    public static FileSizeLimit parse(@Nonnull String value) {
        var size = SIZE.matcher(value);
        if (!size.matches()) {
            throw new IllegalArgumentException(
                    "Expected a whole number of bytes, or one followed by B, KiB or MiB");
        }
        long unit =
                switch (String.valueOf(size.group(2)).toLowerCase(Locale.ROOT)) {
                    case "kib" -> KIB;
                    case "mib" -> MIB;
                    default -> 1;
                };
        try {
            return new FileSizeLimit(Math.multiplyExact(Long.parseLong(size.group(1)), unit));
        } catch (ArithmeticException | NumberFormatException overflow) {
            throw new IllegalArgumentException("Expected a size from 1 byte to 256MiB");
        }
    }

    /** Whether a file of this size is read. Empty files never are. */
    public boolean accepts(long size) {
        return size > 0 && size <= bytes;
    }

    /** The size in the largest unit that states it exactly. */
    @Nonnull
    public String label() {
        if (bytes % MIB == 0) {
            return bytes / MIB + " MiB";
        }
        if (bytes % KIB == 0) {
            return bytes / KIB + " KiB";
        }
        return bytes == 1 ? "1 byte" : bytes + " bytes";
    }
}
