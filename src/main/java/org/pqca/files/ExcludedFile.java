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
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.List;

/** The identity of a file whose other names must also be excluded from a directory scan. */
public record ExcludedFile(@Nonnull Path path, @Nullable Object key) {
    @Nonnull
    public static List<ExcludedFile> existing(@Nonnull List<Path> paths) throws IOException {
        // Capture the identities of regular files before the walk starts.
        var excluded = new ArrayList<ExcludedFile>();
        for (Path file : paths) {
            if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) continue;
            var attrs =
                    Files.readAttributes(
                            file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            excluded.add(new ExcludedFile(file, attrs.fileKey()));
        }
        return List.copyOf(excluded);
    }

    public boolean matches(@Nonnull Path root, @Nonnull Path file, @Nullable Object candidate) {
        // Prefer the identities captured before either path could change.
        if (key != null && candidate != null) return key.equals(candidate);

        // isSameFile follows links. Leave replacements to the normal read-error policy.
        var input = new ScanFileReader(file, root);
        try {
            return bothRegular(input) && Files.isSameFile(path, file) && bothRegular(input);
        } catch (IOException changed) {
            // Either path can disappear during comparison. Let the reader check the candidate.
            return false;
        }
    }

    private boolean bothRegular(@Nonnull ScanFileReader input) {
        return Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) && input.isRegularFile();
    }
}
