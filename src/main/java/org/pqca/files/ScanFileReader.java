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
import java.nio.channels.SeekableByteChannel;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Set;

record ScanFileReader(@Nonnull Path contents, @Nullable Path root) {
    static final class ReplacedException extends IOException {
        private ReplacedException() {
            super("replaced");
        }
    }

    @Nonnull
    InputStream open() throws IOException {
        return Channels.newInputStream(openChannel());
    }

    @Nonnull
    SeekableByteChannel openChannel() throws IOException {
        // Extracted image files have no scan root to walk.
        if (root == null) {
            return openCheckedChannel();
        }

        // Use directory handles when the filesystem supports them.
        Path relative = root.relativize(contents);
        DirectoryStream<Path> directory = Files.newDirectoryStream(root);
        if (directory instanceof SecureDirectoryStream<Path> secure) {
            return openSecurely(secure, relative);
        }
        directory.close();
        return openCheckedChannel();
    }

    @Nonnull
    private static SeekableByteChannel openSecurely(
            @Nonnull SecureDirectoryStream<Path> parent, @Nonnull Path relative)
            throws IOException {
        try {
            // Opening a named pipe can block even when the provider expects a directory.
            for (int i = 0; i < relative.getNameCount() - 1; i++) {
                Path name = relative.getName(i);
                if (!attributes(parent, name).isDirectory()) {
                    throw new ReplacedException();
                }

                // Resolve each name against its open parent without following links.
                var previous = parent;
                parent = previous.newDirectoryStream(name, LinkOption.NOFOLLOW_LINKS);
                previous.close();
            }

            // Only open a regular file at the final name.
            Path name = relative.getFileName();
            if (!attributes(parent, name).isRegularFile()) {
                throw new ReplacedException();
            }
            return parent.newByteChannel(
                    name, Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS));
        } finally {
            parent.close();
        }
    }

    @Nonnull
    private static BasicFileAttributes attributes(
            @Nonnull SecureDirectoryStream<Path> parent, @Nonnull Path name) throws IOException {
        return parent.getFileAttributeView(
                        name, BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS)
                .readAttributes();
    }

    /**
     * Open the file on platforms without {@link SecureDirectoryStream}. Checking before and after
     * the open narrows the window for a concurrent replacement but cannot close it.
     */
    @Nonnull
    InputStream openChecked() throws IOException {
        return Channels.newInputStream(openCheckedChannel());
    }

    @Nonnull
    private SeekableByteChannel openCheckedChannel() throws IOException {
        // Reject special files before opening them and refuse links at the final name.
        requireRegular();
        SeekableByteChannel input =
                Files.newByteChannel(
                        contents, Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS));

        // Discard the stream if a second check finds that the path has changed type.
        try {
            requireRegular();
            return input;
        } catch (IOException changed) {
            input.close();
            throw changed;
        }
    }

    boolean isRegularFile() {
        try {
            requireRegular();
            return true;
        } catch (IOException unavailable) {
            return false;
        }
    }

    private void requireRegular() throws IOException {
        // Check each directory below the root without following symbolic links.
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

        // The final entry must itself be a regular file.
        if (!attributes(contents).isRegularFile()) {
            throw new ReplacedException();
        }
    }

    @Nonnull
    private static BasicFileAttributes attributes(@Nonnull Path path) throws IOException {
        return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
    }
}
