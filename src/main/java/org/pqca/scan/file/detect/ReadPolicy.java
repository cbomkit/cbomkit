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
import java.io.IOException;
import java.util.Optional;
import org.pqca.files.ScanFile;
import org.pqca.scan.file.ScanCoverage;

public enum ReadPolicy {
    DIRECTORY,
    IMAGE;

    @Nonnull
    Optional<FileContent> read(@Nonnull ScanFile file, @Nonnull ScanCoverage coverage)
            throws IOException {
        // FileContent handles size limits before and after reading the file.
        try {
            return FileContent.read(file, coverage);
        } catch (IOException error) {
            unreadable(file, coverage, error);
            return Optional.empty();
        }
    }

    void unreadable(
            @Nonnull ScanFile file, @Nonnull ScanCoverage coverage, @Nonnull IOException error)
            throws IOException {
        // Only directory scans can continue after a read failure.
        if (this == DIRECTORY) {
            coverage.unreadableFile(file, error);
            return;
        }

        // Report the image path without exposing the temporary storage location.
        throw new IOException(file.path() + ": cannot read the extracted file", error);
    }
}
