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
package org.pqca.files.ignore;

import jakarta.annotation.Nonnull;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.List;
import org.pqca.files.FileErrors;
import org.pqca.files.ignore.IgnorePatterns.InvalidPatternException;

/** Loads the ignore file at the root of a local directory or checkout. */
public final class IgnoreFile {
    @Nonnull public static final String FILE_NAME = ".cbomkitignore";

    private IgnoreFile() {}

    /**
     * @throws InvalidPatternException if the file is a symbolic link or has a malformed pattern
     * @throws IOException if the root or its ignore file is inaccessible
     */
    @Nonnull
    public static IgnorePatterns read(@Nonnull Path root) throws IOException {
        // Distinguish an absent ignore file from a failed lookup.
        Path file = root.resolve(FILE_NAME);
        BasicFileAttributes attrs;
        try {
            attrs =
                    Files.readAttributes(
                            file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException missing) {
            return IgnorePatterns.NONE;
        } catch (IOException error) {
            String path = Files.isReadable(root) && Files.isExecutable(root) ? FILE_NAME : ".";
            throw FileErrors.readFailure(path, error);
        }

        // Reject links explicitly. Directories and special files hold no patterns.
        if (attrs.isSymbolicLink()) {
            throw new InvalidPatternException(FILE_NAME + " must not be a symbolic link");
        }
        if (!attrs.isRegularFile()) return IgnorePatterns.NONE;

        return IgnorePatterns.parse(readLines(file), FILE_NAME);
    }

    @Nonnull
    private static List<String> readLines(@Nonnull Path file) throws IOException {
        // The file may have become a symlink since the attribute check.
        try (var input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS);
                var reader =
                        new BufferedReader(
                                new InputStreamReader(
                                        input, StandardCharsets.UTF_8.newDecoder()))) {
            // Keep malformed UTF-8 and other read failures on the checked IOException path.
            var lines = new ArrayList<String>();
            String line;
            while ((line = reader.readLine()) != null) {
                lines.add(line);
            }
            return lines;
        } catch (IOException error) {
            throw FileErrors.readFailure(FILE_NAME, error);
        }
    }
}
