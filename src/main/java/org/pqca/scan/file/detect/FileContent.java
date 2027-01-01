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
package org.pqca.scan.file.detect;

import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.apache.commons.io.input.BoundedInputStream;
import org.pqca.files.ScanFile;
import org.pqca.scan.file.ScanCoverage;

/**
 * The contents of one scanned file or decoded field, classified as binary or UTF-8 text.
 *
 * <p>Locations identify evidence in the original file. A decoded value retains the entire location
 * of its enclosing field, even when it contains several independent objects.
 */
public final class FileContent {
    // Larger files are rarely configuration or key material and would dominate scan time.
    private static final long MAX_SIZE = 4L * 1024 * 1024;

    // A NUL byte this early marks a binary file. Text detectors never see such a file.
    private static final int BINARY_PROBE = 8192;

    @Nonnull private final String path;
    @Nonnull private final byte[] bytes;
    @Nullable private final String text;
    @Nullable private final FindingLocation origin;
    @Nullable private int[] lineStarts;
    @Nullable private int[] byteOffsets;

    private FileContent(
            @Nonnull String path,
            @Nonnull byte[] bytes,
            @Nullable String text,
            @Nullable FindingLocation origin) {
        this.path = path;
        this.bytes = bytes;
        this.text = text;
        this.origin = origin;
    }

    /** Check the uncompressed size before reading a file or spooling an image entry. */
    public static boolean isScannableSize(long size) {
        return size > 0 && size <= MAX_SIZE;
    }

    @Nonnull
    static Optional<FileContent> read(@Nonnull ScanFile file, @Nonnull ScanCoverage coverage)
            throws IOException {
        // Avoid opening files already known to be empty or oversized.
        long size =
                file.size() >= 0
                        ? file.size()
                        : Files.readAttributes(
                                        file.contents(),
                                        BasicFileAttributes.class,
                                        LinkOption.NOFOLLOW_LINKS)
                                .size();

        // The file may have grown or shrunk since the walk read its attributes.
        if (isScannableSize(size)) {
            try (InputStream input = file.open()) {
                byte[] bytes = readBounded(input);
                if (isScannableSize(bytes.length))
                    return Optional.of(new FileContent(file.path(), bytes, decode(bytes), null));
                size = bytes.length;
            }
        }

        // Record one skip using the most recent size.
        coverage.skip(
                file.path(), size == 0 ? ScanCoverage.Reason.EMPTY : ScanCoverage.Reason.LARGE);
        return Optional.empty();
    }

    /**
     * Read a file that the scan has already counted, or that lies outside the scanned filesystem.
     * Returns nothing if it is empty or too large.
     */
    @Nonnull
    public static Optional<FileContent> readUncounted(@Nonnull ScanFile file) throws IOException {
        try (InputStream input = file.open()) {
            byte[] bytes = readBounded(input);
            return isScannableSize(bytes.length)
                    ? Optional.of(new FileContent(file.path(), bytes, decode(bytes), null))
                    : Optional.empty();
        }
    }

    @Nonnull
    static byte[] readBounded(@Nonnull InputStream input) throws IOException {
        // Java 21's channel readNBytes(int) can stop at a stale size. Read to EOF,
        // limiting the stream to one byte beyond the largest eligible file.
        return BoundedInputStream.builder()
                .setInputStream(input)
                .setMaxCount(MAX_SIZE + 1)
                .get()
                .readAllBytes();
    }

    @Nonnull
    public static FileContent ofText(@Nonnull String path, @Nonnull String text) {
        return new FileContent(path, text.getBytes(StandardCharsets.UTF_8), text, null);
    }

    @Nonnull
    public static FileContent ofBytes(@Nonnull String path, @Nonnull byte[] bytes) {
        return new FileContent(path, bytes.clone(), decode(bytes), null);
    }

    /** Give a decoded value its own content while retaining its field location. */
    @Nonnull
    public FileContent embedded(@Nonnull byte[] decoded, @Nonnull FindingLocation location) {
        return new FileContent(
                path, decoded.clone(), decode(decoded), origin == null ? location : origin);
    }

    boolean isEmbedded() {
        return origin != null;
    }

    @Nullable private static String decode(@Nonnull byte[] bytes) {
        // Reject obvious binary data before decoding the entire file.
        for (int i = 0; i < Math.min(bytes.length, BINARY_PROBE); i++) {
            if (bytes[i] == 0) {
                return null;
            }
        }

        // Reject malformed UTF-8 and NULs beyond the initial probe.
        try {
            String text =
                    StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
            return text.indexOf('\0') >= 0 ? null : text;
        } catch (CharacterCodingException binary) {
            return null;
        }
    }

    /** The slash-separated path from the scan root. */
    @Nonnull
    public String path() {
        return path;
    }

    @Nonnull
    public byte[] bytes() {
        return bytes;
    }

    /** The decoded text, or nothing for a binary file. */
    @Nonnull
    public Optional<String> text() {
        return Optional.ofNullable(text);
    }

    /** The file name in lower case, for detectors that select files by name. */
    @Nonnull
    public String lowerCaseName() {
        return path.substring(path.lastIndexOf('/') + 1).toLowerCase(java.util.Locale.ROOT);
    }

    /** Evidence for a whole input, including a binary object inside a text field. */
    @Nonnull
    public DetectionLocation location() {
        return location(FindingLocation.wholeFile());
    }

    /** Evidence at the start of a one-based line. */
    @Nonnull
    public DetectionLocation location(int line) {
        return location(line, 0);
    }

    /** Evidence at a zero-based column on a one-based line. */
    @Nonnull
    public DetectionLocation location(int line, int column) {
        return location(FindingLocation.line(line).atColumn(column));
    }

    /**
     * Translate the primary position to mapper evidence, preserving an enclosing field's column.
     */
    @Nonnull
    public DetectionLocation location(@Nonnull FindingLocation location) {
        return switch (origin == null ? location : origin) {
            case FindingLocation.WholeFile ignored -> new DetectionLocation(path);
            case FindingLocation.LineRanges lines ->
                    new DetectionLocation(path, lines.primary().first(), lines.column());
        };
    }

    /** The lines of the text, without their terminators. */
    @Nonnull
    public List<String> lines() {
        return text == null ? List.of() : text.lines().toList();
    }

    /** The one-based line that contains a character offset of the text. */
    public int lineAt(int offset) {
        // Between line starts, the insertion point is already the one-based line number.
        int index = Arrays.binarySearch(lineStarts(), Math.max(0, offset));
        return index >= 0 ? index + 1 : -index - 1;
    }

    /**
     * A value that occupies only characters {@code start} up to {@code end} of its lines, such as a
     * member of minified JSON. The location starts at the first character and records the value's
     * UTF-8 bytes, which is how credential rules count positions.
     */
    @Nonnull
    public FindingLocation.LineRanges span(int start, int end) {
        // The value can continue over several lines, e.g. in pretty-printed JSON.
        int line = lineAt(start);
        int[] bytes = byteOffsets();
        return FindingLocation.lines(line, lineAt(Math.max(start, end - 1)))
                .atColumn(start - lineStarts()[line - 1])
                .withPrimaryBytes(bytes[start], bytes[end]);
    }

    @Nonnull
    private int[] byteOffsets() {
        // Build the byte index only when a detector reports part of a line.
        if (byteOffsets == null) {
            String content = text == null ? "" : text;
            int[] offsets = new int[content.length() + 1];
            int bytes = 0;
            for (int i = 0; i < content.length(); i++) {
                offsets[i] = bytes;
                char c = content.charAt(i);
                if (c < 0x80) {
                    bytes++;
                } else if (c < 0x800) {
                    bytes += 2;
                } else if (Character.isHighSurrogate(c) && i + 1 < content.length()) {
                    // A surrogate pair encodes one four-byte code point.
                    bytes += 4;
                    offsets[++i] = bytes;
                } else {
                    bytes += 3;
                }
            }
            offsets[content.length()] = bytes;
            byteOffsets = offsets;
        }

        return byteOffsets;
    }

    @Nonnull
    private int[] lineStarts() {
        // Build the line index only when a detector needs a source location.
        if (lineStarts == null) {
            List<Integer> starts = new ArrayList<>(List.of(0));
            String content = text == null ? "" : text;
            for (int i = 0; i < content.length(); i++) {
                if (content.charAt(i) == '\n') {
                    starts.add(i + 1);
                }
            }
            lineStarts = starts.stream().mapToInt(Integer::intValue).toArray();
        }

        return lineStarts;
    }
}
