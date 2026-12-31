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
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;

/** Describe read failures without exposing paths or contents from filesystem exceptions. */
public final class FileErrors {
    private FileErrors() {}

    @Nonnull
    public static IOException readFailure(@Nonnull String path, @Nonnull IOException error) {
        return new IOException(path + ": " + cause(error));
    }

    @Nonnull
    public static String cause(@Nonnull IOException error) {
        return cause(error, null);
    }

    @Nonnull
    public static String cause(@Nonnull IOException error, @Nullable ScanFile file) {
        // Preserve specific filesystem errors even if the path has since changed.
        if (error instanceof AccessDeniedException) return "permission denied";
        if (error instanceof NoSuchFileException) return "disappeared";

        // Some platforms report a replaced file as a generic I/O failure.
        if (error instanceof ScanFileReader.ReplacedException
                || (file != null && !file.isRegularFile())) {
            return "replaced";
        }
        return "cannot read";
    }
}
