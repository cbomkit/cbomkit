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
package org.pqca.scan.file.detect.parsing;

import com.fasterxml.jackson.core.JsonFactory;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;

/** Locates armored blocks in source text. Each detector decodes the blocks it recognizes. */
public record ArmoredBlockLocator(@Nonnull List<Block> blocks) {
    @Nonnull private static final JsonFactory JSON = new JsonFactory();
    private static final String BEGIN = "-----BEGIN ";
    private static final String ESCAPED_LF = "\\n";

    @Nonnull
    private static final Pattern BLOCK_START = Pattern.compile(BEGIN + "([A-Z0-9 ]+)-----[ \\t]*");

    private record Header(@Nonnull String label, @Nonnull String footer, int line, int column) {}

    /** The complete armor and the original source coordinates of its header and footer. */
    public record Block(
            @Nonnull String label, @Nonnull String text, @Nonnull FindingLocation location) {
        /** The text can contain a private key. Keep it out of diagnostics. */
        @Override
        public String toString() {
            return "Block[location=" + location + "]";
        }
    }

    /** The armored blocks of a text file, in file order. */
    @Nonnull
    public static List<Block> inText(@Nonnull FileContent file) {
        return file.parse(ArmoredBlockLocator.class, ArmoredBlockLocator::locate).blocks();
    }

    @Nonnull
    private static ArmoredBlockLocator locate(@Nonnull FileContent file) {
        // Keep only the header until we find a complete multiline block.
        List<String> lines = file.lines();
        List<Block> blocks = new ArrayList<>();
        @Nullable Header open = null;

        // A new header, including an escaped one, supersedes an unfinished block.
        for (int line = 1; line <= lines.size(); line++) {
            String text = lines.get(line - 1);
            @Nullable Header header = findHeader(text, line);
            if (header != null) {
                open = header;
            } else if (mayContainEscapedBlock(text)) {
                open = null;
                blocks.addAll(escapedBlocks(text, line));
            } else if (open != null && text.strip().equals(open.footer())) {
                blocks.add(multilineBlock(lines, open, line));
                open = null;
            }
        }

        return new ArmoredBlockLocator(List.copyOf(blocks));
    }

    @Nullable private static Header findHeader(@Nonnull String text, int line) {
        // A multiline header occupies its own line, possibly indented.
        String content = text.stripLeading();
        Matcher header = BLOCK_START.matcher(content);
        if (!header.matches()) {
            return null;
        }

        // Build the expected footer once for the entire block.
        String label = header.group(1);
        return new Header(label, footer(label), line, text.length() - content.length());
    }

    @Nonnull
    private static String footer(@Nonnull String label) {
        return "-----END " + label + "-----";
    }

    @Nonnull
    private static Block multilineBlock(
            @Nonnull List<String> lines, @Nonnull Header header, int lastLine) {
        // YAML literal blocks can indent every line, including both markers.
        String text =
                lines.subList(header.line() - 1, lastLine).stream()
                        .map(String::stripLeading)
                        .collect(Collectors.joining("\n", "", "\n"));

        // Keep the original header column and the full physical line range.
        var location = FindingLocation.lines(header.line(), lastLine).atColumn(header.column());
        return new Block(header.label(), text, location);
    }

    private static boolean mayContainEscapedBlock(@Nonnull String text) {
        return text.contains(BEGIN) && text.contains(ESCAPED_LF);
    }

    @Nonnull
    private static List<Block> escapedBlocks(@Nonnull String text, int line) {
        // One source line can contain several independent string literals.
        List<Block> blocks = new ArrayList<>();
        Matcher header = BLOCK_START.matcher(text);
        while (header.find()) {
            int end = findEscapedFooter(text, header);
            if (end < 0) {
                continue;
            }

            // Use the original marker position even when unescaping changes the length.
            @Nullable String block = unescape(text.substring(header.start(), end));
            if (block != null) {
                var location = FindingLocation.line(line).atColumn(header.start());
                blocks.add(new Block(header.group(1), block, location));
            }
        }
        return blocks;
    }

    /** Returns the exclusive end of the matching footer, or -1 for an incomplete block. */
    private static int findEscapedFooter(@Nonnull String text, @Nonnull Matcher header) {
        // The header must be followed by an escaped LF or CRLF.
        int start = header.end();
        if (!text.startsWith(ESCAPED_LF, start) && !text.startsWith("\\r\\n", start)) {
            return -1;
        }

        // Stop at the first marker so a missing footer cannot swallow a later key.
        int marker = text.indexOf("-----", start);
        if (marker < 0 || !text.startsWith(ESCAPED_LF, marker - ESCAPED_LF.length())) {
            return -1;
        }
        String expected = footer(header.group(1));
        return text.startsWith(expected, marker) ? marker + expected.length() : -1;
    }

    /** JSON writers can escape base64 characters as well as line breaks. */
    @Nullable private static String unescape(@Nonnull String literal) {
        try (var parser = JSON.createParser('"' + literal + '"')) {
            String block = parser.nextTextValue();
            return parser.nextToken() == null ? block : null;
        } catch (IOException malformed) {
            // Parser diagnostics can include private key material.
            return null;
        }
    }
}
