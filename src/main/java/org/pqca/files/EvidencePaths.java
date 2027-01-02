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
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * The slash-separated names of files relative to a scan root, as reports show them.
 *
 * <p>A file name can hold bytes that are not UTF-8, which {@link Path#toString()} replaces with
 * U+FFFD, so that different files get the same name. Such a path starts with {@code ./} instead,
 * with each undecodable byte written as {@code %XX} and each percent sign as {@code %25}. No other
 * relative path starts with {@code ./}, because no file can be named {@code .}, so the escaped form
 * never collides with the name of another file.
 */
public final class EvidencePaths {
    private static final String ESCAPED = "./";

    private EvidencePaths() {}

    /** The name of a file below the root. */
    @Nonnull
    public static String relative(@Nonnull Path root, @Nonnull Path file) {
        Path relative = root.relativize(file);
        String path = relative.toString().replace(file.getFileSystem().getSeparator(), "/");

        // Only a replacement character can stand for bytes that the conversion lost.
        if (path.indexOf('\uFFFD') < 0) {
            return path;
        }
        return decode(bytes(file, relative.getNameCount()));
    }

    /** The path without its escape marker, for comparison with directory names. */
    @Nonnull
    public static String unmarked(@Nonnull String path) {
        return path.startsWith(ESCAPED) ? path.substring(ESCAPED.length()) : path;
    }

    /** The bytes of the last names of a path. The URI of a file keeps them percent-encoded. */
    @Nonnull
    private static byte[] bytes(@Nonnull Path file, int names) {
        String[] segments = file.toUri().getRawPath().split("/");
        String tail =
                String.join(
                        "/",
                        Arrays.copyOfRange(segments, segments.length - names, segments.length));

        var bytes = new ByteArrayOutputStream();
        for (int i = 0; i < tail.length(); ) {
            if (tail.charAt(i) == '%') {
                bytes.write(HexFormat.fromHexDigits(tail, i + 1, i + 3));
                i += 3;
            } else {
                int character = tail.codePointAt(i);
                bytes.writeBytes(Character.toString(character).getBytes(StandardCharsets.UTF_8));
                i += Character.charCount(character);
            }
        }
        return bytes.toByteArray();
    }

    /** Decode UTF-8, and escape the whole path if any byte of it cannot be decoded. */
    @Nonnull
    static String decode(@Nonnull byte[] bytes) {
        var decoder = StandardCharsets.UTF_8.newDecoder();
        var input = ByteBuffer.wrap(bytes);
        var output = CharBuffer.allocate(bytes.length);
        var plain = new StringBuilder();
        var escaped = new StringBuilder(ESCAPED);
        boolean undecodable = false;

        while (true) {
            var result = decoder.decode(input, output, true);
            String valid = output.flip().toString();
            output.clear();
            plain.append(valid);
            escaped.append(valid.replace("%", "%25"));
            if (!result.isError()) {
                return undecodable ? escaped.toString() : plain.toString();
            }

            // Write out the bytes that the decoder rejected and continue after them.
            undecodable = true;
            for (int i = 0; i < result.length(); i++) {
                escaped.append('%').append(HexFormat.of().withUpperCase().toHexDigits(input.get()));
            }
        }
    }
}
