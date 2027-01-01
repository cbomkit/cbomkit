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

import jakarta.annotation.Nonnull;

/**
 * Matches slash-separated paths against doublestar glob patterns, as {@code
 * github.com/bmatcuk/doublestar/v4} {@code Match} does, so ignore files written for cbomkit-theia
 * keep their meaning.
 *
 * <ul>
 *   <li>{@code *} matches any run of characters within one path segment, {@code ?} one of them.
 *   <li>{@code **} between slashes, or at either end, matches zero or more whole segments. Inside a
 *       segment it is a single {@code *}.
 *   <li>{@code [abc]}, {@code [a-z]} and their negations {@code [!..]} and {@code [^..]} match one
 *       character. Unlike {@code ?}, a class can match a slash.
 *   <li>{@code {a,b}} matches either alternative. Alternatives can nest and can be empty.
 *   <li>A backslash matches the next character literally.
 * </ul>
 *
 * <p>Ported from doublestar 4.10.4 ({@code match.go} and {@code validate.go}), Copyright (c) 2014
 * Bob Matcuk, MIT License. Indexes count UTF-16 units rather than UTF-8 bytes, which is equivalent
 * because every special character is ASCII.
 */
final class Glob {
    private static final char SEPARATOR = '/';

    private Glob() {}

    /**
     * Whether the pattern is well formed: classes and alternatives close, escapes have a target.
     */
    static boolean isValid(@Nonnull String pattern) {
        // Count braces only outside escapes and character classes.
        int depth = 0;
        int length = pattern.length();
        for (int i = 0; i < length; i++) {
            switch (pattern.charAt(i)) {
                case '\\' -> {
                    if (++i >= length) {
                        return false;
                    }
                }
                case '[' -> {
                    if (++i >= length) {
                        return false;
                    }
                    if (pattern.charAt(i) == '^' || pattern.charAt(i) == '!') {
                        i++;
                    }
                    if (i >= length || pattern.charAt(i) == ']') {
                        return false;
                    }
                    i = closingBracket(pattern, i);
                    if (i == length) {
                        return false;
                    }
                }
                case '{' -> depth++;
                case '}' -> {
                    if (depth == 0) {
                        return false;
                    }
                    depth--;
                }
                default -> {}
            }
        }

        return depth == 0;
    }

    /** Whether the whole path matches. A malformed pattern matches nothing. */
    static boolean matches(@Nonnull String pattern, @Nonnull String path) {
        return isValid(pattern) && matchesValidated(pattern, path);
    }

    /** Match a pattern already checked by {@link #isValid} when the ignore rules were loaded. */
    static boolean matchesValidated(@Nonnull String pattern, @Nonnull String path) {
        return match(pattern, path, -1, -1, -1, -1, 0, 0);
    }

    private static boolean match(
            @Nonnull String pattern,
            @Nonnull String name,
            int doublestarPattern,
            int doublestarName,
            int starPattern,
            int starName,
            int p,
            int n) {
        // A double star can span directories only at a segment boundary.
        int patternLength = pattern.length();
        int nameLength = name.length();
        boolean segmentStart = p == 0 || pattern.charAt(p - 1) == SEPARATOR;

        // Try the next token before expanding either saved wildcard.
        next:
        while (n < nameLength) {
            if (p < patternLength) {
                switch (pattern.charAt(p)) {
                    case '*' -> {
                        p++;
                        if (p < patternLength && pattern.charAt(p) == '*') {
                            // A doublestar spans segments only between separators.
                            p++;
                            if (segmentStart) {
                                if (p >= patternLength) {
                                    return true;
                                }
                                if (pattern.charAt(p) == SEPARATOR) {
                                    p++;
                                    doublestarPattern = p;
                                    doublestarName = n;
                                    starPattern = -1;
                                    starName = -1;
                                    continue;
                                }
                            }
                        }

                        // Save the position where a single-segment match can resume.
                        segmentStart = false;
                        starPattern = p;
                        starName = n;
                        continue;
                    }
                    case '?' -> {
                        segmentStart = false;
                        if (name.charAt(n) != SEPARATOR) {
                            p++;
                            n += Character.charCount(name.codePointAt(n));
                            continue;
                        }
                    }
                    case '[' -> {
                        segmentStart = false;
                        int end = matchClass(pattern, p + 1, name.codePointAt(n));
                        if (end >= 0) {
                            p = end;
                            n += Character.charCount(name.codePointAt(n));
                            continue;
                        }
                    }
                    case '{' -> {
                        // Try each alternative in place of the whole group.
                        int close = closingBrace(pattern, p + 1);
                        int start = p + 1;
                        while (true) {
                            int comma = nextAlternative(pattern, start, close);
                            int end = comma < 0 ? close : comma;
                            String expanded =
                                    pattern.substring(0, p)
                                            + pattern.substring(start, end)
                                            + pattern.substring(close + 1);
                            if (match(
                                    expanded,
                                    name,
                                    doublestarPattern,
                                    doublestarName,
                                    starPattern,
                                    starName,
                                    p,
                                    n)) {
                                return true;
                            }
                            if (comma < 0) {
                                return false;
                            }
                            start = comma + 1;
                        }
                    }
                    default -> {
                        int literal = pattern.charAt(p) == '\\' ? p + 1 : p;
                        int expected = pattern.codePointAt(literal);
                        if (expected == name.codePointAt(n)) {
                            p = literal + Character.charCount(expected);
                            n += Character.charCount(expected);
                            segmentStart = expected == SEPARATOR;
                            continue;
                        }
                    }
                }
            }

            // Let the last star take one more character, but never a separator.
            if (starPattern >= 0 && name.charAt(starName) != SEPARATOR) {
                starName += Character.charCount(name.codePointAt(starName));
                p = starPattern;
                n = starName;
                segmentStart = false;
                continue;
            }

            // Let the last doublestar take one more whole segment.
            if (doublestarPattern >= 0) {
                n = doublestarName;
                while (n < nameLength) {
                    char c = name.charAt(n);
                    n += Character.charCount(name.codePointAt(n));
                    if (c == SEPARATOR) {
                        doublestarName = n;
                        p = doublestarPattern;
                        segmentStart = true;
                        continue next;
                    }
                }
            }

            return false;
        }

        // The remaining pattern must match without consuming any more characters.
        return matchesEmpty(pattern.substring(p));
    }

    /**
     * Matches one character against the class whose first character is at {@code start}.
     *
     * @return the index after the closing bracket, or -1 if the character is not in the class
     */
    private static int matchClass(@Nonnull String pattern, int start, int character) {
        // A leading ! or ^ inverts the entire class.
        int length = pattern.length();
        int i = start;
        boolean negate = pattern.charAt(i) == '!' || pattern.charAt(i) == '^';
        if (negate) {
            i++;
        }

        // Track the previous character as a possible lower bound for a range.
        boolean matched = false;
        int last = -1;
        while (i < length && pattern.charAt(i) != ']') {
            int c = pattern.codePointAt(i);
            i += Character.charCount(c);

            // A dash denotes a range only when it has both endpoints.
            if (last >= 0 && c == '-' && i < length && pattern.charAt(i) != ']') {
                if (pattern.charAt(i) == '\\') {
                    i++;
                }
                int high = pattern.codePointAt(i);
                i += Character.charCount(high);
                if (last <= character && character <= high) {
                    matched = true;
                    break;
                }
                last = -1;
                continue;
            }

            // An escaped character is literal, even if it is a dash.
            if (c == '\\') {
                c = pattern.codePointAt(i);
                i += Character.charCount(c);
            }
            if (c == character) {
                matched = true;
                break;
            }
            last = c;
        }

        // Apply negation once, after testing the class members.
        if (matched == negate) {
            return -1;
        }
        return closingBracket(pattern, i) + 1;
    }

    /**
     * Whether the rest of a pattern matches the end of a name, e.g. {@code /**} after a directory.
     */
    private static boolean matchesEmpty(@Nonnull String rest) {
        // These patterns can match a path that has already ended.
        switch (rest) {
            case "", "*", "**", "/**", "**/", "/**/" -> {
                return true;
            }
            default -> {}
        }

        // A brace group can still match if one alternative and the suffix are both empty matches.
        if (rest.charAt(0) != '{') {
            return false;
        }
        int close = closingBrace(rest, 1);
        int start = 1;
        while (true) {
            int comma = nextAlternative(rest, start, close);
            int end = comma < 0 ? close : comma;
            if (matchesEmpty(rest.substring(start, end) + rest.substring(close + 1))) {
                return true;
            }
            if (comma < 0) {
                return false;
            }
            start = comma + 1;
        }
    }

    /** The index of the brace that closes the group opened just before {@code from}. */
    private static int closingBrace(@Nonnull String pattern, int from) {
        // Ignore braces inside escapes and character classes when counting nested groups.
        int depth = 1;
        for (int i = from; i < pattern.length(); i++) {
            char c = pattern.charAt(i);
            if (c == '\\') {
                i++;
            } else if (c == '[') {
                i = closingBracket(pattern, i + 1);
            } else if (c == '{') {
                depth++;
            } else if (c == '}' && --depth == 0) {
                return i;
            }
        }

        throw new IllegalArgumentException("Unclosed alternative in " + pattern);
    }

    /** The index of the next top-level comma before {@code end}, or -1. */
    private static int nextAlternative(@Nonnull String pattern, int from, int end) {
        // Only commas at the current depth separate alternatives.
        int depth = 1;
        for (int i = from; i < end; i++) {
            char c = pattern.charAt(i);
            if (c == '\\') {
                i++;
            } else if (c == '[') {
                i = closingBracket(pattern, i + 1);
            } else if (c == '{') {
                depth++;
            } else if (c == '}') {
                depth--;
            } else if (c == ',' && depth == 1) {
                return i;
            }
        }

        return -1;
    }

    /** The next unescaped closing bracket at or after {@code from}, or the end. */
    private static int closingBracket(@Nonnull String pattern, int from) {
        for (int i = from; i < pattern.length(); i++) {
            if (pattern.charAt(i) == '\\') {
                i++;
            } else if (pattern.charAt(i) == ']') {
                return i;
            }
        }

        return pattern.length();
    }
}
