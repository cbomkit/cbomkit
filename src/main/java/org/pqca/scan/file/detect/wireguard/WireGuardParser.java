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
package org.pqca.scan.file.detect.wireguard;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/** Reads the sections and key assignments recognized by WireGuard's {@code wg} tool. */
final class WireGuardParser {
    private static final int KEY_BYTES = 32;
    private static final int ENCODED_LENGTH = 44;

    private WireGuardParser() {}

    enum Role {
        PRIVATE,
        PUBLIC,
        PRESHARED
    }

    /** The decoded bytes and the character range of their original, possibly spaced, value. */
    record Property(@Nonnull Role role, @Nonnull byte[] bytes, int start, int end) {}

    @Nonnull
    static List<Property> keys(@Nonnull String text) {
        // Most files can be rejected at their first significant character.
        int start = nextStatement(text, 0);
        if (start == text.length() || text.charAt(start) != '[') {
            return List.of();
        }

        // A foreign section anywhere rules out the entire file. Hold back earlier keys until EOF.
        List<Property> keys = new ArrayList<>();
        String section = "";
        while (start < text.length()) {
            // wg reads through LF, removes the comment and treats any remaining CR as whitespace.
            int newline = text.indexOf('\n', start);
            int end = newline < 0 ? text.length() : newline;
            int comment = text.indexOf('#', start, end);
            int limit = comment < 0 ? end : comment;

            if (text.charAt(start) == '[') {
                section = name(text, start, limit);
                if (!section.equals("[interface]") && !section.equals("[peer]")) {
                    return List.of();
                }
            } else {
                int equals = text.indexOf('=', start, limit);
                if (equals >= 0) {
                    String property = section + name(text, start, equals);
                    readKey(property, text, equals + 1, limit, keys);
                }
            }
            start = nextStatement(text, end);
        }
        return keys;
    }

    private static int nextStatement(@Nonnull String text, int offset) {
        // Skip empty lines and whole-line comments without copying the rest of the file.
        while (offset < text.length()) {
            char c = text.charAt(offset);
            if (c == '#') {
                int newline = text.indexOf('\n', offset);
                if (newline < 0) {
                    return text.length();
                }
                offset = newline + 1;
            } else if (space(c)) {
                offset++;
            } else {
                break;
            }
        }
        return offset;
    }

    private static void readKey(
            @Nonnull String property,
            @Nonnull String text,
            int start,
            int end,
            @Nonnull List<Property> keys) {
        // Only a section and property together identify the role of these bare base64 values.
        @Nullable Role role =
                switch (property) {
                    case "[interface]privatekey" -> Role.PRIVATE;
                    case "[peer]publickey" -> Role.PUBLIC;
                    case "[peer]presharedkey" -> Role.PRESHARED;
                    default -> null;
                };
        if (role == null) {
            return;
        }

        // Keep the original value offsets so credentials in a trailing comment remain visible.
        while (start < end && space(text.charAt(start))) {
            start++;
        }
        while (end > start && space(text.charAt(end - 1))) {
            end--;
        }
        String encoded = compact(text, start, end, ENCODED_LENGTH);
        if (encoded.length() != ENCODED_LENGTH) {
            return;
        }

        // Java accepts stray trailing bits. wg requires the canonical padded encoding.
        try {
            byte[] bytes = Base64.getDecoder().decode(encoded);
            if (bytes.length == KEY_BYTES
                    && Base64.getEncoder().encodeToString(bytes).equals(encoded)) {
                keys.add(new Property(role, bytes, start, end));
            }
        } catch (IllegalArgumentException malformed) {
            // Leave this value unclaimed and continue with later keys.
        }
    }

    @Nonnull
    private static String name(@Nonnull String text, int start, int end) {
        return compact(text, start, end, "PresharedKey".length()).toLowerCase(Locale.ROOT);
    }

    @Nonnull
    private static String compact(@Nonnull String text, int start, int end, int limit) {
        // Reject non-ASCII lookalikes and oversized input before case folding or decoding.
        var result = new StringBuilder(limit);
        for (int i = start; i < end; i++) {
            char c = text.charAt(i);
            if (space(c)) {
                continue;
            }
            if (c > 127 || result.length() == limit) {
                return "";
            }
            result.append(c);
        }
        return result.toString();
    }

    private static boolean space(char c) {
        return c == ' ' || (c >= '\t' && c <= '\r');
    }
}
