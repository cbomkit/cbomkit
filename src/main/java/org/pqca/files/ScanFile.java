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
import java.nio.channels.Channels;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Set;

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
    /** The path no longer leads to a regular file through real directories. */
    static final class ReplacedException extends IOException {
        private ReplacedException() {
            super("replaced");
        }
    }

    public ScanFile(@Nonnull String path, @Nonnull Path contents, long size) {
        this(path, contents, size, null);
    }

    public ScanFile(@Nonnull String path, @Nonnull Path contents) {
        this(path, contents, -1);
    }

    /** Open the file without following a link in any path component below the root. */
    @Nonnull
    public InputStream open() throws IOException {
        if (root == null) {
            return openChecked();
        }

        DirectoryStream<Path> directory = Files.newDirectoryStream(root);
        if (!(directory instanceof SecureDirectoryStream<Path>)) {
            directory.close();
            return openChecked();
        }

        // Resolve each name against an open directory, so replacing a parent cannot redirect it.
        var parent = (SecureDirectoryStream<Path>) directory;
        try {
            Path relative = root.relativize(contents);
            for (int i = 0; i < relative.getNameCount() - 1; i++) {
                var child =
                        parent.newDirectoryStream(relative.getName(i), LinkOption.NOFOLLOW_LINKS);
                parent.close();
                parent = child;
            }

            // Opening a named pipe can block, so check the type first.
            Path name = relative.getFileName();
            var view =
                    parent.getFileAttributeView(
                            name, BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (!view.readAttributes().isRegularFile()) {
                throw new ReplacedException();
            }
            return Channels.newInputStream(
                    parent.newByteChannel(
                            name, Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)));
        } finally {
            parent.close();
        }
    }

    /**
     * Open the file on platforms without {@link SecureDirectoryStream}. Checking before and after
     * the open narrows the window for a concurrent replacement but cannot close it.
     */
    @Nonnull
    InputStream openChecked() throws IOException {
        requireRegular();
        InputStream input = Files.newInputStream(contents, LinkOption.NOFOLLOW_LINKS);
        try {
            requireRegular();
            return input;
        } catch (IOException changed) {
            input.close();
            throw changed;
        }
    }

    /** Whether a second look, without following links, finds no regular file. */
    boolean isReplaced() {
        try {
            requireRegular();
            return false;
        } catch (IOException changed) {
            return true;
        }
    }

    private void requireRegular() throws IOException {
        if (root != null) {
            Path directory = root;
            Path relative = root.relativize(contents);
            for (int i = 0; i < relative.getNameCount() - 1; i++) {
                directory = directory.resolve(relative.getName(i));
                if (!attributes(directory).isDirectory()) {
                    throw new ReplacedException();
                }
            }
        }
        if (!attributes(contents).isRegularFile()) {
            throw new ReplacedException();
        }
    }

    @Nonnull
    private static BasicFileAttributes attributes(@Nonnull Path path) throws IOException {
        return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }
}
