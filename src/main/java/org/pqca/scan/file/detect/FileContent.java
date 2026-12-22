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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import org.pqca.files.ScanFile;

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
    @Nullable private Map<Class<?>, Object> parsed;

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

    /** Reads a file that a detector can analyze, or nothing for empty and oversized files. */
    @Nonnull
    public static Optional<FileContent> read(@Nonnull ScanFile file) throws IOException {
        // Skip empty and oversized files before allocating a buffer.
        long size = Files.size(file.contents());
        if (size == 0 || size > MAX_SIZE) {
            return Optional.empty();
        }

        // Read once so binary and text detectors share the same content.
        byte[] bytes;
        try (InputStream input = Files.newInputStream(file.contents())) {
            bytes = input.readAllBytes();
        }
        return Optional.of(new FileContent(file.path(), bytes, decode(bytes), null));
    }

    @Nonnull
    public static FileContent ofText(@Nonnull String path, @Nonnull String text) {
        return new FileContent(path, text.getBytes(StandardCharsets.UTF_8), text, null);
    }

    @Nonnull
    public static FileContent ofBytes(@Nonnull String path, @Nonnull byte[] bytes) {
        return new FileContent(path, bytes.clone(), decode(bytes), null);
    }

    /** Give a decoded value its own content and parser cache while retaining its field location. */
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

    /** Cache one result per parser result type. Each decoded value has its own cache. */
    @Nonnull
    public <T> T parse(@Nonnull Class<T> type, @Nonnull Function<FileContent, T> parser) {
        if (parsed == null) {
            parsed = new HashMap<>();
        }
        return type.cast(parsed.computeIfAbsent(type, ignored -> parser.apply(this)));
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
