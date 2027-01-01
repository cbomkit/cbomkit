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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.zip.CRC32;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipFile;
import org.apache.commons.compress.archivers.zip.ZipMethod;
import org.apache.commons.compress.compressors.xz.XZUtils;
import org.pqca.files.ZipFormat;
import org.pqca.scan.file.detect.FileContent;

/**
 * Validates one archive entry and reads it within the limits.
 *
 * <p>Entry names are only used as labels. Nested archives are copied to temporary files with
 * generated names, so nothing an archive contains decides where the scanner writes.
 */
final class ArchiveEntryReader {
    /** Why an entry is left out. The scan continues with the next one. */
    static final class Skipped extends Exception {
        private Skipped(@Nonnull String reason) {
            super(reason, null, false, false);
        }
    }

    /**
     * What was read from an entry.
     *
     * @param content the bytes, unless the entry is over the file size limit
     * @param nested a temporary copy, if the entry is itself an archive
     */
    record Read(@Nullable byte[] content, @Nullable Path nested) implements AutoCloseable {
        @Override
        public void close() throws IOException {
            if (nested != null) {
                Files.deleteIfExists(nested);
            }
        }
    }

    @Nonnull private static final Pattern DRIVE = Pattern.compile("^[A-Za-z]:");

    @Nonnull private final ArchiveLimits limits;
    @Nullable private final Path scratch;

    /**
     * @param scratch where nested archives are copied, or {@code null} for the system default
     */
    ArchiveEntryReader(@Nonnull ArchiveLimits limits, @Nullable Path scratch) {
        this.limits = limits;
        this.scratch = scratch;
    }

    /**
     * The path ignore patterns match for an entry: its name without redundant separators and {@code
     * .} segments.
     *
     * @throws Skipped if the name is absolute or leaves the archive
     */
    @Nonnull
    static String ignorePath(@Nonnull String archive, @Nonnull String name) throws Skipped {
        String path = name.replace('\\', '/');
        if (path.startsWith("/")
                || DRIVE.matcher(path).find()
                || List.of(path.split("/")).contains("..")) {
            throw new Skipped("unsafe entry name");
        }
        return archive
                + "/"
                + Arrays.stream(name.split("/"))
                        .filter(part -> !part.isEmpty() && !part.equals("."))
                        .collect(Collectors.joining("/"));
    }

    /**
     * @param canNest whether an archive at this level may still be opened
     * @throws Skipped if the entry cannot or must not be read
     * @throws IOException if the scanner cannot use its own temporary files
     */
    @Nonnull
    Read read(@Nonnull ZipFile zip, @Nonnull ZipArchiveEntry entry, boolean canNest)
            throws IOException, Skipped {
        check(zip, entry);

        long size = entry.getSize();
        try (InputStream input = open(zip, entry)) {
            byte[] head = head(input);
            if (ZipFormat.matches(head)) {
                if (!canNest) {
                    throw new Skipped("archives nested more than " + limits.depth() + " deep");
                }
                return readArchive(input, head, entry);
            }
            if (!FileContent.isScannableSize(size)) {
                return new Read(null, null);
            }
            return new Read(readContent(input, head, entry), null);
        } catch (ScratchChannel.Failure failure) {
            throw failure;
        } catch (CorruptEntry | RuntimeException error) {
            throw new Skipped("corrupt entry");
        }
    }

    private void check(@Nonnull ZipFile zip, @Nonnull ZipArchiveEntry entry) throws Skipped {
        if (entry.isUnixSymlink()) {
            throw new Skipped("symbolic link");
        }
        // Commons Compress reports XZ as readable even without the library that decodes it.
        if (!zip.canReadEntryData(entry)
                || (entry.getMethod() == ZipMethod.XZ.getCode()
                        && !XZUtils.isXZCompressionAvailable())) {
            throw new Skipped("encrypted or unsupported compression");
        }
        if (limits.exceedsRatio(entry.getSize(), entry.getCompressedSize())) {
            throw new Skipped("compression ratio over " + limits.ratio());
        }
    }

    /** A decoding failure, kept apart from failures to write the scanner's own files. */
    private static final class CorruptEntry extends IOException {
        private CorruptEntry(@Nullable Throwable cause) {
            super(cause);
        }
    }

    @Nonnull
    private static InputStream open(@Nonnull ZipFile zip, @Nonnull ZipArchiveEntry entry)
            throws Skipped {
        try {
            return zip.getInputStream(entry);
        } catch (IOException error) {
            throw new Skipped("corrupt entry");
        }
    }

    @Nonnull
    private static byte[] head(@Nonnull InputStream input) throws CorruptEntry {
        try {
            return input.readNBytes(ZipFormat.SIGNATURE_LENGTH);
        } catch (IOException error) {
            throw new CorruptEntry(error);
        }
    }

    private static int decode(@Nonnull InputStream input, @Nonnull byte[] buffer)
            throws CorruptEntry {
        try {
            return input.read(buffer);
        } catch (IOException error) {
            throw new CorruptEntry(error);
        }
    }

    /** Copies exactly the declared number of bytes, so a false size cannot exceed the limits. */
    @Nonnull
    private Read readArchive(
            @Nonnull InputStream input, @Nonnull byte[] head, @Nonnull ZipArchiveEntry entry)
            throws IOException {
        long size = entry.getSize();
        Path nested =
                scratch == null
                        ? Files.createTempFile("cbomkit-archive-", "")
                        : Files.createTempFile(scratch, "cbomkit-archive-", "");
        boolean complete = false;
        try {
            var checksum = new CRC32();
            try (OutputStream out = Files.newOutputStream(nested)) {
                out.write(head);
                checksum.update(head);
                long left = size - head.length;
                byte[] buffer = new byte[8192];
                int read;
                while (left >= 0 && (read = decode(input, buffer)) >= 0) {
                    left -= read;
                    if (left >= 0) {
                        out.write(buffer, 0, read);
                        checksum.update(buffer, 0, read);
                    }
                }
                if (left != 0) {
                    throw new CorruptEntry(null);
                }
            }
            verify(entry, checksum);
            byte[] content = FileContent.isScannableSize(size) ? Files.readAllBytes(nested) : null;
            complete = true;
            return new Read(content, nested);
        } finally {
            if (!complete) {
                Files.deleteIfExists(nested);
            }
        }
    }

    @Nonnull
    private static byte[] readContent(
            @Nonnull InputStream input, @Nonnull byte[] head, @Nonnull ZipArchiveEntry entry)
            throws CorruptEntry {
        int size = (int) entry.getSize();
        if (head.length > size) {
            throw new CorruptEntry(null);
        }
        byte[] content = Arrays.copyOf(head, size);
        try {
            int rest = size - head.length;
            if (input.readNBytes(content, head.length, rest) != rest || input.read() >= 0) {
                throw new CorruptEntry(null);
            }
        } catch (IOException error) {
            throw new CorruptEntry(error);
        }
        var checksum = new CRC32();
        checksum.update(content);
        verify(entry, checksum);
        return content;
    }

    /** {@link ZipFile} does not verify checksums itself. */
    private static void verify(@Nonnull ZipArchiveEntry entry, @Nonnull CRC32 checksum)
            throws CorruptEntry {
        if (checksum.getValue() != entry.getCrc()) {
            throw new CorruptEntry(null);
        }
    }
}
