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
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;

/** Finds the boundaries of interleaved armored blocks in a single pass. */
public record ArmoredBlocks(@Nonnull List<Block> blocks) {
    @Nonnull private static final JsonFactory JSON = new JsonFactory();

    @Nonnull
    private static final Pattern BLOCK_START =
            Pattern.compile("-----BEGIN ([A-Z0-9 ]+)-----[ \\t]*");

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
        return file.parse(ArmoredBlocks.class, ArmoredBlocks::parse).blocks();
    }

    @Nonnull
    private static ArmoredBlocks parse(@Nonnull FileContent file) {
        // Keep the opening location until a matching footer closes the block.
        List<Block> blocks = new ArrayList<>();
        StringBuilder block = new StringBuilder();
        @Nullable String label = null;
        String footer = "";
        int begin = 0;
        int column = 0;
        List<String> lines = file.lines();

        for (int index = 0; index < lines.size(); index++) {
            int line = index + 1;
            String text = lines.get(index);

            // A new header recovers from an unterminated block earlier in the file.
            // A YAML literal block indents the whole PEM, including both boundaries.
            String content = text.stripLeading();
            Matcher header = BLOCK_START.matcher(content);
            if (header.matches()) {
                label = header.group(1);
                footer = "-----END " + label + "-----";
                begin = line;
                column = text.length() - content.length();
                block.setLength(0);
            } else if (text.contains("-----BEGIN ") && text.contains("\\n")) {
                addEscapedBlocks(blocks, line, text);
                label = null;
                continue;
            }

            // Accumulate only lines belonging to an open block.
            if (label == null) {
                continue;
            }
            block.append(content).append('\n');
            if (content.stripTrailing().equals(footer)) {
                blocks.add(
                        new Block(
                                label,
                                block.toString(),
                                FindingLocation.lines(begin, line).atColumn(column)));
                label = null;
            }
        }

        return new ArmoredBlocks(List.copyOf(blocks));
    }

    /** Decode escapes only inside a complete block, keeping the original marker coordinates. */
    private static void addEscapedBlocks(
            @Nonnull List<Block> blocks, int line, @Nonnull String text) {
        // Look for encoded line breaks immediately after each header.
        Matcher header = BLOCK_START.matcher(text);
        while (header.find()) {
            if (!text.startsWith("\\n", header.end()) && !text.startsWith("\\r\\n", header.end())) {
                continue;
            }

            // Stop at the next boundary so an incomplete block cannot swallow a later key.
            int end = text.indexOf("-----", header.end());
            String label = header.group(1);
            String footer = "-----END " + label + "-----";
            if (end < 0 || !text.startsWith("\\n", end - 2) || !text.startsWith(footer, end)) {
                continue;
            }

            // JSON writers can escape base64 characters as well as the line breaks.
            String literal = '"' + text.substring(header.start(), end + footer.length()) + '"';
            try (var parser = JSON.createParser(literal)) {
                String block = parser.nextTextValue();
                if (block != null && parser.nextToken() == null) {
                    blocks.add(
                            new Block(
                                    label,
                                    block,
                                    FindingLocation.line(line).atColumn(header.start())));
                }
            } catch (IOException malformed) {
                // Skip this literal without logging its contents or hiding a later block.
            }
        }
    }
}
