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
package org.pqca.files;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Path;

/**
 * A regular file in a scanned tree.
 *
 * @param path the slash-separated path from the scan root
 * @param contents where to read the file
 * @param size the size found by the walk, or -1 if it is not known
 * @param root the directory that must contain the file when it is opened, or null for a file that
 *     the scanner extracted itself
 */
public record ScanFile(
        @Nonnull String path, @Nonnull Path contents, long size, @Nullable Path root) {
    public ScanFile(@Nonnull String path, @Nonnull Path contents) {
        this(path, contents, -1, null);
    }

    @Nonnull
    public InputStream open() throws IOException {
        return new ScanFileReader(contents, root).open();
    }

    /** Like {@link #open}, for readers that need to seek. */
    @Nonnull
    public SeekableByteChannel openChannel() throws IOException {
        return new ScanFileReader(contents, root).openChannel();
    }

    boolean isRegularFile() {
        return new ScanFileReader(contents, root).isRegularFile();
    }
}
