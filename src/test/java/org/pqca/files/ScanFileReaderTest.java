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

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ScanFileReaderTest {
    @Nonnull @TempDir Path temp;

    @Test
    void nestedFilesOpenBelowTheRoot() throws IOException {
        // Exercise more than one directory handle before opening the file.
        Path root = temp.toRealPath();
        Path key = Files.createDirectories(root.resolve("a/b")).resolve("key");
        Files.writeString(key, "inside");
        var reader = new ScanFileReader(key, root);

        // Run the fallback explicitly even on filesystems that support secure streams.
        assertTrue(reader.isRegularFile());
        try (var input = reader.open();
                var checked = reader.openChecked()) {
            assertEquals("inside", new String(input.readAllBytes(), StandardCharsets.UTF_8));
            assertEquals("inside", new String(checked.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    @Test
    void aReplacedParentDirectoryIsNotFollowed() throws IOException {
        // The same filename exists inside and outside the scan root.
        Path root = Files.createDirectory(temp.resolve("root")).toRealPath();
        Path sub = Files.createDirectory(root.resolve("sub"));
        Path key = Files.writeString(sub.resolve("key"), "inside");
        var file = new ScanFile("sub/key", key, Files.size(key), root);
        Path outside = Files.createDirectory(temp.resolve("outside"));
        Path other = Files.writeString(outside.resolve("key"), "outside");

        // Replace the parent after the walk has listed the file.
        Files.move(sub, temp.resolve("moved"));
        Files.createSymbolicLink(sub, outside);

        // The alias check and both readers must reject the substituted parent.
        assertFalse(new ExcludedFile(other, null).matches(root, key, null));
        assertReplaced(file);
    }

    @ParameterizedTest
    @ValueSource(strings = {"sub", "sub/key"})
    void aNamedPipeReplacingAParentOrFileDoesNotBlock(@Nonnull String replaced) throws Exception {
        // Capture the file as the walk saw it, before either path changed.
        Path root = temp.toRealPath();
        Path sub = Files.createDirectory(root.resolve("sub"));
        Path key = Files.writeString(sub.resolve("key"), "inside");
        var file = new ScanFile("sub/key", key, Files.size(key), root);

        // A secure directory stream can block opening an intermediate pipe too.
        Path pipe = root.resolve(replaced);
        Files.move(pipe, root.resolve("moved"));
        try {
            assumeTrue(new ProcessBuilder("mkfifo", pipe.toString()).start().waitFor() == 0);
        } catch (IOException missing) {
            assumeTrue(false, "mkfifo is unavailable");
        }

        // A blocking read would wait indefinitely for a writer.
        assertTimeoutPreemptively(Duration.ofSeconds(10), () -> assertReplaced(file));
    }

    @Test
    void extractedFilesAreCheckedWithoutAScanRoot() throws IOException {
        // An image entry is read from a temporary file.
        Path contents = Files.writeString(temp.resolve("entry"), "data");
        var reader = new ScanFileReader(contents, null);
        assertTrue(reader.isRegularFile());
        try (var input = reader.open()) {
            assertEquals("data", new String(input.readAllBytes(), StandardCharsets.UTF_8));
        }

        // The final filename must still be checked when there is no directory walk.
        Path target = Files.move(contents, temp.resolve("target"));
        Files.createSymbolicLink(contents, target);
        assertFalse(reader.isRegularFile());
        assertThrows(ScanFileReader.ReplacedException.class, reader::open);
    }

    private static void assertReplaced(@Nonnull ScanFile file) {
        // Providers can return a generic I/O error when a parent becomes a link.
        var reader = new ScanFileReader(file.contents(), file.root());
        assertFalse(reader.isRegularFile());
        var error = assertThrows(IOException.class, reader::open);
        assertEquals("replaced", FileErrors.cause(error, file));

        // The fallback detects the replacement during its explicit type check.
        assertThrows(ScanFileReader.ReplacedException.class, reader::openChecked);
    }
}
