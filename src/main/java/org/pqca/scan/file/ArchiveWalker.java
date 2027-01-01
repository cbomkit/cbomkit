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
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipFile;
import org.pqca.files.FileTree;
import org.pqca.files.ScanFile;
import org.pqca.files.ZipFormat;
import org.pqca.files.ignore.IgnorePatterns;
import org.pqca.scan.file.detect.ArchivePaths;
import org.pqca.scan.file.detect.FileAnalyzer;
import org.pqca.scan.file.detect.FileContent;

/**
 * Passes each file to the analyzer and, for ZIP-based archives, each entry as well. Nested archives
 * are followed. An entry is located by the archive's path, {@code !/} and the entry's name, see
 * {@link ArchivePaths}.
 */
public final class ArchiveWalker implements FileTree.Visitor {
    /** Reads the files of a scan and receives what is small enough to analyze. */
    interface ContentHandler {
        /** Returns nothing for a file that is skipped, after counting it. */
        @Nonnull
        Optional<FileContent> read(@Nonnull ScanFile file) throws IOException;

        void accept(@Nonnull FileContent content) throws IOException;

        void unreadable(@Nonnull ScanFile file, @Nonnull IOException error) throws IOException;

        void ignored();
    }

    /** One archive being walked. */
    private record Archive(
            @Nonnull String location, @Nonnull String ignorePath, int depth, boolean scratch) {}

    @Nonnull private final ContentHandler handler;
    @Nonnull private final IgnorePatterns ignored;
    @Nonnull private final ArchiveLimits limits;
    @Nonnull private final ArchiveEntryReader reader;

    public ArchiveWalker(@Nonnull FileAnalyzer analyzer, @Nonnull IgnorePatterns ignored) {
        this(handler(analyzer), ignored, ArchiveLimits.DEFAULT, null);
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

    @Nonnull
    private static ContentHandler handler(@Nonnull FileAnalyzer analyzer) {
        return new ContentHandler() {
            @Override
            @Nonnull
            public Optional<FileContent> read(@Nonnull ScanFile file) throws IOException {
                return analyzer.read(file);
            }

            @Override
            public void accept(@Nonnull FileContent content) throws IOException {
                analyzer.analyze(content);
            }

            @Override
            public void unreadable(@Nonnull ScanFile file, @Nonnull IOException error)
                    throws IOException {
                analyzer.unreadable(file, error);
            }

            @Override
            public void ignored() {
                analyzer.ignored();
            }
        };
    }

    @Override
    public void visit(@Nonnull ScanFile file) throws IOException {
        String location = ArchivePaths.escape(file.path());
        var input = new ScanFile(location, file.contents(), file.size(), file.root());

        // A large archive is not analyzed itself, so it must not count as a skipped file.
        byte[] head;
        try {
            long size = file.size() >= 0 ? file.size() : Files.size(file.contents());
            head = size > 0 && !FileContent.isScannableSize(size) ? head(input) : null;
        } catch (IOException error) {
            handler.unreadable(input, error);
            return;
        }

        if (head == null || !ZipFormat.matches(head)) {
            // The file itself is analyzed as before, whether or not it is an archive.
            Optional<FileContent> content = handler.read(input);
            if (content.isEmpty()) {
                return;
            }
            handler.accept(content.get());
            byte[] bytes = content.get().bytes();
            head = Arrays.copyOf(bytes, Math.min(bytes.length, ZipFormat.SIGNATURE_LENGTH));
        }

        if (ZipFormat.matches(head)) {
            try {
                walk(
                        input,
                        new Archive(location, file.path(), 1, false),
                        new ArchiveBudget(limits));
            } catch (ScratchChannel.Failure failure) {
                throw failure.getCause();
            }
        }
    }

    @Nonnull
    private static byte[] head(@Nonnull ScanFile file) throws IOException {
        try (InputStream input = file.open()) {
            return input.readNBytes(ZipFormat.SIGNATURE_LENGTH);
        }
    }

    private void walk(
            @Nonnull ScanFile file, @Nonnull Archive archive, @Nonnull ArchiveBudget budget)
            throws IOException {
        SeekableByteChannel channel;
        try {
            // Opened like any scanned file, so a replacement link is not followed.
            channel = file.openChannel();
        } catch (IOException error) {
            // A scanner-owned copy that cannot be opened stops the scan.
            if (archive.scratch()) {
                throw error;
            }
            handler.unreadable(file, error);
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
                handler.ignored();
                return true;
            }
            try (var read = reader.read(zip, entry, archive.depth() < limits.depth())) {
                if (read.content() != null) {
                    handler.accept(FileContent.ofBytes(location, read.content()));
                }
                if (read.nested() != null) {
                    walk(
                            new ScanFile(location, read.nested()),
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
