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

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.*;

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.files.ignore.IgnorePatterns.InvalidPatternException;

class IgnoreFileTest {
    @Nonnull @TempDir Path root;

    @Test
    void missingFileHasNoPatterns() throws IOException {
        assertTrue(IgnoreFile.read(root).isEmpty());
    }

    @Test
    void aDirectoryNamedLikeTheIgnoreFileHoldsNoPatterns() throws IOException {
        Files.createDirectory(root.resolve(IgnoreFile.FILE_NAME));
        assertTrue(IgnoreFile.read(root).isEmpty());
    }

    @Test
    void rootPatternsCombineWithCommandLineOptions() throws IOException {
        // Combine rules from both sources before testing any paths.
        Files.writeString(root.resolve(IgnoreFile.FILE_NAME), "# keys\nfixtures/\n");
        IgnorePatterns combined = IgnoreFile.read(root).and(IgnorePatterns.of(List.of("*.tmp")));

        // Only the root-level fixtures directory is excluded by the file.
        assertTrue(combined.ignoresFile("fixtures/key.pem"));
        assertTrue(combined.ignoresFile("a.tmp"));
        assertFalse(combined.ignoresFile("src/key.pem"));
    }

    @Test
    void rejectsLinksEvenWhenTheirTargetIsReadable() throws IOException {
        // A valid target must not be able to supply exclusions through a link.
        Path target = Files.writeString(root.resolve("rules"), "*.pem");
        Files.createSymbolicLink(root.resolve(IgnoreFile.FILE_NAME), target);

        var error = assertThrows(InvalidPatternException.class, () -> IgnoreFile.read(root));
        assertEquals(".cbomkitignore must not be a symbolic link", error.getMessage());
    }

    @Test
    void invalidPatternsIdentifyTheFileWithoutQuotingItsContents() throws IOException {
        Files.writeString(root.resolve(IgnoreFile.FILE_NAME), "ok/\n[private-pattern\n");

        var error = assertThrows(InvalidPatternException.class, () -> IgnoreFile.read(root));
        assertTrue(error.getMessage().contains("in .cbomkitignore"));
        assertFalse(error.getMessage().contains("private-pattern"));
    }

    @Test
    void malformedUtf8IsAReadFailure() throws IOException {
        Files.write(root.resolve(IgnoreFile.FILE_NAME), new byte[] {(byte) 0xff});

        var error = assertThrows(IOException.class, () -> IgnoreFile.read(root));
        assertEquals(".cbomkitignore: cannot read", error.getMessage());
    }

    @Test
    void unreadableFileIsFatal() throws IOException {
        // Deny access to the file while leaving the root readable.
        assumeTrue(Files.getFileStore(root).supportsFileAttributeView("posix"));
        Path file = Files.writeString(root.resolve(IgnoreFile.FILE_NAME), "*.tmp");
        var before = Files.getPosixFilePermissions(file);
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("---------"));

        // The diagnostic must identify the file that failed.
        try {
            assumeFalse(Files.isReadable(file));
            var error = assertThrows(IOException.class, () -> IgnoreFile.read(root));
            assertEquals(".cbomkitignore: permission denied", error.getMessage());
        } finally {
            Files.setPosixFilePermissions(file, before);
        }
    }
}
