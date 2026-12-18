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

import com.ibm.mapper.utils.DetectionLocation;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/**
 * The contents of one scanned file, read once and classified as binary or UTF-8 text.
 *
 * <p>Evidence from a text file records the path and, when known, the line. Evidence from a binary
 * file records only the path, because a binary file has no source coordinates.
 */
public final class FileContent {
    // Larger files are rarely configuration or key material and would dominate scan time.
    private static final long MAX_SIZE = 4L * 1024 * 1024;

    // A NUL byte this early marks a binary file. Text detectors never see such a file.
    private static final int BINARY_PROBE = 8192;

    @Nonnull private final String path;
    @Nonnull private final byte[] bytes;
    @Nullable private final String text;
    @Nullable private int[] lineStarts;

    private FileContent(@Nonnull String path, @Nonnull byte[] bytes, @Nullable String text) {
        this.path = path;
        this.bytes = bytes;
        this.text = text;
    }

    /** Reads a file that a detector can analyze, or nothing for empty and oversized files. */
    @Nonnull
    public static Optional<FileContent> read(@Nonnull ScanFile file) throws IOException {
        return read(file, null);
    }

    public static Optional<FileContent> read(@Nonnull ScanFile file, @Nullable ScanCoverage coverage) throws IOException {
        long size = Files.size(file.contents());
        if (excluded(file, size, coverage)) {
            return Optional.empty();
        }
        byte[] bytes;
        try (InputStream input = Files.newInputStream(file.contents())) {
            bytes = input.readNBytes((int) MAX_SIZE + 1);
        }
        if (excluded(file, bytes.length, coverage)) {
            return Optional.empty();
        }
        return Optional.of(new FileContent(file.path(), bytes, decode(bytes)));
    }

    private static boolean excluded(ScanFile file, long size, @Nullable ScanCoverage coverage) {
        if (size > 0 && size <= MAX_SIZE) {
            return false;
        }
        if (coverage != null) {
            coverage.skip(file.path(), size == 0 ? "zero bytes" : "over 4 MiB");
        }
        return true;
    }

    @Nonnull
    public static FileContent ofText(@Nonnull String path, @Nonnull String text) {
        return new FileContent(path, text.getBytes(StandardCharsets.UTF_8), text);
    }

    @Nonnull
    public static FileContent ofBytes(@Nonnull String path, @Nonnull byte[] bytes) {
        return new FileContent(path, bytes.clone(), decode(bytes));
    }

    @Nullable
    private static String decode(@Nonnull byte[] bytes) {
        for (int i = 0; i < Math.min(bytes.length, BINARY_PROBE); i++) {
            if (bytes[i] == 0) {
                return null;
            }
        }
        try {
            String text =
                    StandardCharsets.UTF_8
                            .newDecoder()
                            .decode(ByteBuffer.wrap(bytes))
                            .toString();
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

    /** Evidence for the whole file. */
    @Nonnull
    public DetectionLocation location() {
        return new DetectionLocation(path);
    }

    /** Evidence at the start of a one-based line. */
    @Nonnull
    public DetectionLocation location(int line) {
        return location(line, 0);
    }

    /** Evidence at a zero-based column on a one-based line. */
    @Nonnull
    public DetectionLocation location(int line, int column) {
        return new DetectionLocation(path, line, column);
    }

    /** The lines of the text, without their terminators. */
    @Nonnull
    public List<String> lines() {
        return text == null ? List.of() : text.lines().toList();
    }

    /** The one-based line that contains a character offset of the text. */
    public int lineAt(int offset) {
        int index = Arrays.binarySearch(lineStarts(), Math.max(0, offset));
        // Between line starts, the insertion point is already the one-based line number.
        return index >= 0 ? index + 1 : -index - 1;
    }

    @Nonnull
    private int[] lineStarts() {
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
