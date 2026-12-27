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
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipFile;
import org.pqca.files.FileTree;
import org.pqca.files.IgnorePatterns;
import org.pqca.files.ScanFile;
import org.pqca.files.ZipFormat;
import org.pqca.scan.file.detect.FileAnalyzer;
import org.pqca.scan.file.detect.FileContent;

/**
 * Passes each file to the analyzer and, for ZIP-based archives, each entry as well. Nested archives
 * are followed. An entry is located by the archive's path, {@code !/} and the entry's name.
 *
 * <p>Entry names are only used as labels. Nested archives are copied to temporary files with
 * generated names, so nothing an archive contains decides where the scanner writes.
 */
public final class ArchiveWalker implements FileTree.Visitor {
    /** Separates an archive's path from the name of one of its entries. */
    @Nonnull static final String SEPARATOR = "!/";

    /**
     * Bounds on one archive file and everything nested in it.
     *
     * @param depth levels of archives, counting the file itself
     * @param entries entries across all levels
     * @param bytes declared uncompressed size across all levels
     * @param ratio uncompressed to compressed size of one entry
     * @param ratioFloor entries up to this size may have any ratio
     */
    record Limits(int depth, long entries, long bytes, long ratio, long ratioFloor) {
        @Nonnull static final Limits DEFAULT = new Limits(5, 100_000, 1L << 30, 100, 1L << 20);
    }

    /** What is left of the limits for the archive file being walked. */
    private static final class Budget {
        private long entries;
        private long bytes;

        private Budget(@Nonnull Limits limits) {
            entries = limits.entries();
            bytes = limits.bytes();
        }
    }

    @Nonnull private static final Pattern DRIVE = Pattern.compile("^[A-Za-z]:");
    @Nonnull private static final Pattern CONTROL = Pattern.compile("\\p{Cntrl}");

    @Nonnull private final FileAnalyzer analyzer;
    @Nonnull private final IgnorePatterns ignored;
    @Nonnull private final Limits limits;

    public ArchiveWalker(@Nonnull FileAnalyzer analyzer, @Nonnull IgnorePatterns ignored) {
        this(analyzer, ignored, Limits.DEFAULT);
    }

    ArchiveWalker(
            @Nonnull FileAnalyzer analyzer,
            @Nonnull IgnorePatterns ignored,
            @Nonnull Limits limits) {
        this.analyzer = analyzer;
        this.ignored = ignored;
        this.limits = limits;
    }

    @Override
    public void visit(@Nonnull ScanFile file) throws IOException {
        // The file itself is analyzed as before, whether or not it is an archive.
        analyzer.visit(file);
        if (isArchive(file.contents())) {
            walk(file.contents(), file.path(), file.path(), 1, new Budget(limits));
        }
    }

    private static boolean isArchive(@Nonnull Path file) {
        try (InputStream input = Files.newInputStream(file)) {
            return ZipFormat.matches(input.readNBytes(ZipFormat.SIGNATURE_LENGTH));
        } catch (IOException unreadable) {
            // The analyzer has already reported any failure that matters.
            return false;
        }
    }

    /**
     * @param location how findings name this archive
     * @param ignorePath the same path with plain slashes, which ignore patterns match
     */
    private void walk(
            @Nonnull Path archive,
            @Nonnull String location,
            @Nonnull String ignorePath,
            int depth,
            @Nonnull Budget budget)
            throws IOException {
        ZipFile zip;
        try {
            zip = ZipFile.builder().setPath(archive).get();
        } catch (IOException | RuntimeException error) {
            skip(location, "corrupt or unsupported archive");
            return;
        }

        try (zip) {
            List<ZipArchiveEntry> entries = Collections.list(zip.getEntries());

            // Check the whole directory first, so an oversized archive is not partly inflated.
            if (entries.size() > budget.entries) {
                skip(location, "more than " + limits.entries() + " entries, with nested archives");
                return;
            }
            long bytes = budget.bytes;
            for (ZipArchiveEntry entry : entries) {
                long size = Math.max(0, entry.getSize());
                if (size > bytes) {
                    skip(
                            location,
                            "uncompressed size over "
                                    + limits.bytes()
                                    + " bytes, with nested archives");
                    return;
                }
                bytes -= size;
            }
            budget.entries -= entries.size();
            budget.bytes = bytes;

            int oversized = 0;
            for (ZipArchiveEntry entry : entries) {
                if (!visitEntry(zip, entry, location, ignorePath, depth, budget)) {
                    oversized++;
                }
            }
            if (oversized > 0) {
                skip(
                        location,
                        oversized == 1
                                ? "1 entry over the file size limit"
                                : oversized + " entries over the file size limit");
            }
        }
    }

    /** Returns false for a file that was left out only because of its size. */
    private boolean visitEntry(
            @Nonnull ZipFile zip,
            @Nonnull ZipArchiveEntry entry,
            @Nonnull String archive,
            @Nonnull String archiveIgnorePath,
            int depth,
            @Nonnull Budget budget)
            throws IOException {
        String name = entry.getName();
        String location = archive + SEPARATOR + name;
        if (entry.isDirectory()) {
            return true;
        }
        if (unsafe(name)) {
            skip(location, "unsafe entry name");
            return true;
        }

        String ignorePath = archiveIgnorePath + "/" + name;
        if (ignored.ignoresFile(ignorePath)) {
            return true;
        }
        if (entry.isUnixSymlink()) {
            skip(location, "symbolic link");
            return true;
        }
        if (!zip.canReadEntryData(entry)) {
            skip(location, "encrypted or unsupported compression");
            return true;
        }

        long size = entry.getSize();
        if (size > limits.ratioFloor()
                && size / limits.ratio() >= Math.max(1, entry.getCompressedSize())) {
            skip(location, "compression ratio over " + limits.ratio());
            return true;
        }

        @Nullable byte[] content = null;
        @Nullable Path nested = null;
        try {
            // Read errors skip this entry. Failures while analyzing it are not caught here.
            try (InputStream input = zip.getInputStream(entry)) {
                byte[] head = input.readNBytes(ZipFormat.SIGNATURE_LENGTH);
                boolean isArchive = ZipFormat.matches(head);
                boolean scannable = FileContent.isScannableSize(size);
                if (isArchive && depth >= limits.depth()) {
                    skip(location, "archives nested more than " + limits.depth() + " deep");
                    return true;
                }
                if (isArchive) {
                    nested = Files.createTempFile("cbomkit-archive-", "");
                    try (OutputStream out = Files.newOutputStream(nested)) {
                        out.write(head);
                        copy(input, out, size - head.length);
                    }
                    if (scannable) {
                        content = Files.readAllBytes(nested);
                    }
                } else if (scannable) {
                    content = new byte[(int) size];
                    System.arraycopy(head, 0, content, 0, (int) Math.min(head.length, size));
                    int rest = Math.max(0, content.length - head.length);
                    if (head.length > size
                            || input.readNBytes(content, head.length, rest) != rest
                            || input.read() >= 0) {
                        throw new IOException("Entry size differs from the archive directory");
                    }
                } else {
                    return size == 0;
                }
            } catch (IOException | RuntimeException error) {
                skip(location, "corrupt entry");
                return true;
            }

            if (content != null) {
                analyzer.analyze(FileContent.ofBytes(location, content));
            }
            if (nested != null) {
                walk(nested, location, ignorePath, depth + 1, budget);
            }
            return true;
        } finally {
            if (nested != null) {
                Files.deleteIfExists(nested);
            }
        }
    }

    /** Copies exactly the declared number of bytes, so a false size cannot exceed the limits. */
    private static void copy(@Nonnull InputStream input, @Nonnull OutputStream out, long size)
            throws IOException {
        byte[] buffer = new byte[8192];
        long left = size;
        int read;
        while ((read = input.read(buffer)) >= 0) {
            left -= read;
            if (left < 0) {
                break;
            }
            out.write(buffer, 0, read);
        }
        if (left != 0) {
            throw new IOException("Entry size differs from the archive directory");
        }
    }

    private static boolean unsafe(@Nonnull String name) {
        String path = name.replace('\\', '/');
        return path.startsWith("/")
                || DRIVE.matcher(path).find()
                || List.of(path.split("/")).contains("..");
    }

    private static void skip(@Nonnull String location, @Nonnull String reason) {
        // Entry names come from the scanned content, so keep them from controlling the terminal.
        LOG.warn("Skipping {}: {}", CONTROL.matcher(location).replaceAll("?"), reason);
    }
}
