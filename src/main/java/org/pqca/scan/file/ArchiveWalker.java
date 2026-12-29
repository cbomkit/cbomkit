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

import static org.pqca.CliLogger.LOG;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipFile;
import org.pqca.files.FileTree;
import org.pqca.files.IgnorePatterns;
import org.pqca.files.ScanFile;
import org.pqca.files.ZipFormat;
import org.pqca.scan.file.detect.ArchivePaths;
import org.pqca.scan.file.detect.FileAnalyzer;
import org.pqca.scan.file.detect.FileContent;

/**
 * Passes each file to the analyzer and, for ZIP-based archives, each entry as well. Nested archives
 * are followed. An entry is located by the archive's path, {@code !/} and the entry's name, see
 * {@link ArchivePaths}.
 */
public final class ArchiveWalker implements FileTree.Visitor {
    /** Receives each file and entry that is small enough to analyze. */
    @FunctionalInterface
    interface ContentHandler {
        void accept(@Nonnull FileContent content) throws IOException;
    }

    /** One archive being walked. */
    private record Archive(
            @Nonnull String location, @Nonnull String ignorePath, int depth, boolean scratch) {}

    @Nonnull private final ContentHandler handler;
    @Nonnull private final IgnorePatterns ignored;
    @Nonnull private final ArchiveLimits limits;
    @Nonnull private final ArchiveEntryReader reader;

    public ArchiveWalker(@Nonnull FileAnalyzer analyzer, @Nonnull IgnorePatterns ignored) {
        this(analyzer::analyze, ignored, ArchiveLimits.DEFAULT, null);
    }

    ArchiveWalker(
            @Nonnull ContentHandler handler,
            @Nonnull IgnorePatterns ignored,
            @Nonnull ArchiveLimits limits,
            @Nullable Path scratch) {
        this.handler = handler;
        this.ignored = ignored;
        this.limits = limits;
        this.reader = new ArchiveEntryReader(limits, scratch);
    }

    @Override
    public void visit(@Nonnull ScanFile file) throws IOException {
        String location = ArchivePaths.escape(file.path());

        // The file itself is analyzed as before, whether or not it is an archive.
        Optional<FileContent> content = FileContent.read(new ScanFile(location, file.contents()));
        if (content.isPresent()) {
            handler.accept(content.get());
        }

        // Only files the analyzer did not read need to be opened to recognize them.
        byte[] head;
        if (content.isPresent()) {
            byte[] bytes = content.get().bytes();
            head = Arrays.copyOf(bytes, Math.min(bytes.length, ZipFormat.SIGNATURE_LENGTH));
        } else {
            try (InputStream input = Files.newInputStream(file.contents())) {
                head = input.readNBytes(ZipFormat.SIGNATURE_LENGTH);
            } catch (IOException unreadable) {
                skip(location, "unreadable file");
                return;
            }
        }

        if (ZipFormat.matches(head)) {
            try {
                walk(
                        file.contents(),
                        new Archive(location, file.path(), 1, false),
                        new ArchiveBudget(limits));
            } catch (ScratchChannel.Failure failure) {
                throw failure.getCause();
            }
        }
    }

    private void walk(@Nonnull Path file, @Nonnull Archive archive, @Nonnull ArchiveBudget budget)
            throws IOException {
        SeekableByteChannel channel;
        try {
            channel = FileChannel.open(file, StandardOpenOption.READ);
        } catch (IOException error) {
            // A scanner-owned copy that cannot be opened stops the scan.
            if (archive.scratch()) {
                throw error;
            }
            skip(archive.location(), "unreadable file");
            return;
        }

        // The channel is closed here even when the archive cannot be opened.
        try (channel;
                ZipFile zip =
                        index(
                                archive.scratch() ? new ScratchChannel(channel) : channel,
                                archive,
                                budget)) {
            if (zip != null) {
                walk(zip, archive, budget);
            }
        }
    }

    /** Opens the archive, or reports why it is skipped and returns nothing. */
    @Nullable private static ZipFile index(
            @Nonnull SeekableByteChannel channel,
            @Nonnull Archive archive,
            @Nonnull ArchiveBudget budget) {
        try {
            @Nullable String rejected =
                    budget.chargeDirectory(
                            ZipDirectory.measure(channel, budget.entries(), budget.metadata()));
            if (rejected != null) {
                skip(archive.location(), rejected);
                return null;
            }

            // Local headers repeat the directory and would be kept in memory as well.
            return ZipFile.builder()
                    .setSeekableByteChannel(channel)
                    .setIgnoreLocalFileHeader(true)
                    .get();
        } catch (ScratchChannel.Failure failure) {
            throw failure;
        } catch (IOException | RuntimeException error) {
            skip(archive.location(), "corrupt or unsupported archive");
            return null;
        }
    }

    private void walk(@Nonnull ZipFile zip, @Nonnull Archive archive, @Nonnull ArchiveBudget budget)
            throws IOException {
        List<ZipArchiveEntry> entries = Collections.list(zip.getEntries());

        // Check all declared sizes first, so an oversized archive is not partly inflated.
        @Nullable String rejected = budget.chargeContents(entries);
        if (rejected != null) {
            skip(archive.location(), rejected);
            return;
        }

        int oversized = 0;
        for (ZipArchiveEntry entry : entries) {
            if (!visitEntry(zip, entry, archive, budget)) {
                oversized++;
            }
        }
        if (oversized > 0) {
            skip(
                    archive.location(),
                    oversized == 1
                            ? "1 entry over the file size limit"
                            : oversized + " entries over the file size limit");
        }
    }

    /** Returns false for a file that was left out only because of its size. */
    private boolean visitEntry(
            @Nonnull ZipFile zip,
            @Nonnull ZipArchiveEntry entry,
            @Nonnull Archive archive,
            @Nonnull ArchiveBudget budget)
            throws IOException {
        if (entry.isDirectory()) {
            return true;
        }
        String location = ArchivePaths.entry(archive.location(), entry.getName());
        try {
            String ignorePath =
                    ArchiveEntryReader.ignorePath(archive.ignorePath(), entry.getName());
            if (ignored.ignoresFile(ignorePath)) {
                return true;
            }
            try (var read = reader.read(zip, entry, archive.depth() < limits.depth())) {
                if (read.content() != null) {
                    handler.accept(FileContent.ofBytes(location, read.content()));
                }
                if (read.nested() != null) {
                    walk(
                            read.nested(),
                            new Archive(location, ignorePath, archive.depth() + 1, true),
                            budget);
                    return true;
                }
                return read.content() != null || entry.getSize() == 0;
            }
        } catch (ArchiveEntryReader.Skipped skipped) {
            skip(location, skipped.getMessage());
            return true;
        }
    }

    private static void skip(@Nonnull String location, @Nonnull String reason) {
        LOG.warn("Skipping {}: {}", location, reason);
    }
}
