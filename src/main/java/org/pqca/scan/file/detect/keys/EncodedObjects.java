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
package org.pqca.scan.file.detect.keys;

import com.fasterxml.jackson.core.JsonFactory;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.sshd.common.config.keys.loader.KeyPairResourceParser;
import org.apache.sshd.common.config.keys.loader.ssh2.Ssh2PublicKeyEntryDecoder;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.keys.EncodedObject.Encoding;

/** Locates armored blocks, OpenSSH public-key lines and whole-file binary key material. */
final class EncodedObjects {
    @Nonnull private static final JsonFactory JSON = new JsonFactory();

    @Nonnull
    private static final Pattern BLOCK_START =
            Pattern.compile(
                    "-----BEGIN ((?:[A-Z0-9 ]+ )?(?:KEY|CERTIFICATE)|PKCS7|CMS"
                            + "|(?:NEW )?CERTIFICATE REQUEST"
                            + "|PGP (?:PRIVATE|PUBLIC) KEY BLOCK)-----[ \\t]*");

    @Nonnull
    private static final List<String> SSH2_MARKERS =
            List.of(Ssh2PublicKeyEntryDecoder.BEGIN_MARKER, Ssh2PublicKeyEntryDecoder.END_MARKER);

    private EncodedObjects() {}

    /** A candidate binary file. The decoder validates the entire structure before claiming it. */
    @Nonnull
    static Optional<EncodedObject> wholeFile(@Nonnull FileContent file) {
        // Both OpenPGP packet header formats set the high bit of the first octet.
        byte[] bytes = file.bytes();
        if (bytes.length > 0 && bytes[0] < 0) {
            return Optional.of(new EncodedObject(Encoding.OPENPGP, "", bytes, file.location(), 0));
        }

        return spansWholeFile(bytes)
                ? Optional.of(new EncodedObject(Encoding.DER, "", bytes, file.location(), 0))
                : Optional.empty();
    }

    @Nonnull
    private static Encoding encoding(@Nonnull String label) {
        return label.endsWith(" KEY BLOCK") ? Encoding.OPENPGP : Encoding.PEM;
    }

    /** The armored blocks, OpenSSH public-key lines and WireGuard keys of a text file. */
    @Nonnull
    static List<EncodedObject> inText(@Nonnull FileContent file) {
        // Keep the opening location until a matching footer closes the block.
        List<EncodedObject> objects = new ArrayList<>();
        StringBuilder block = new StringBuilder();
        @Nullable String label = null;
        int begin = 0;
        int column = 0;
        List<String> lines = file.lines();

        for (int index = 0; index < lines.size(); index++) {
            int line = index + 1;
            String text = lines.get(index);

            if (text.contains(Ssh2PublicKeyEntryDecoder.BEGIN_MARKER)) {
                // Stop at either marker so a missing footer cannot swallow the next block.
                var next = KeyPairResourceParser.findMarkerLine(lines, index + 1, SSH2_MARKERS);
                if (next != null && next.getValue() == 1) {
                    int end = next.getKey();
                    String ssh2 = String.join("\n", lines.subList(index, end + 1));
                    objects.add(
                            new EncodedObject(
                                    Encoding.SSH2_PUBLIC,
                                    "",
                                    ssh2.getBytes(StandardCharsets.UTF_8),
                                    file.location(line),
                                    end + 1));
                    index = end;
                }
                label = null;
                continue;
            }

            // SSH key blobs start with the base64-encoded length of the key type.
            if (text.contains("AAAA") && (text.contains("ssh-") || text.contains("ecdsa-"))) {
                objects.add(
                        new EncodedObject(
                                Encoding.OPENSSH_PUBLIC,
                                "",
                                text.getBytes(StandardCharsets.UTF_8),
                                file.location(line),
                                line));
                label = null;
                continue;
            }

            // A new header recovers from an unterminated block earlier in the file.
            // A YAML literal block indents the whole PEM, including both boundaries.
            String content = text.stripLeading();
            Matcher header = BLOCK_START.matcher(content);
            if (header.matches()) {
                label = header.group(1);
                begin = line;
                column = text.length() - content.length();
                block.setLength(0);
            } else if (text.contains("-----BEGIN ") && text.contains("\\n")) {
                addEscapedBlocks(objects, file, line, text);
                label = null;
                continue;
            }

            // Accumulate only lines belonging to an open block.
            if (label == null) {
                continue;
            }
            block.append(content).append('\n');
            if (content.stripTrailing().equals("-----END " + label + "-----")) {
                objects.add(
                        new EncodedObject(
                                encoding(label),
                                label,
                                block.toString().getBytes(StandardCharsets.UTF_8),
                                file.location(begin, column),
                                line));
                label = null;
            }
        }

        objects.addAll(WireGuardConfig.keys(file, lines));
        return objects;
    }

    /** Decode escapes only inside a complete block, keeping the original marker coordinates. */
    private static void addEscapedBlocks(
            @Nonnull List<EncodedObject> objects,
            @Nonnull FileContent file,
            int line,
            @Nonnull String text) {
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
                    objects.add(
                            new EncodedObject(
                                    encoding(label),
                                    label,
                                    block.getBytes(StandardCharsets.UTF_8),
                                    file.location(line, header.start()),
                                    line));
                }
            } catch (IOException malformed) {
                // Skip this literal without logging its contents or hiding a later block.
            }
        }
    }

    /**
     * Whether the bytes are one ASN.1 sequence spanning the entire file. An indefinite length,
     * which BER allows for a streamed CMS container, is checked when the structure is parsed.
     */
    private static boolean spansWholeFile(@Nonnull byte[] bytes) {
        // Only an ASN.1 sequence can represent a supported whole-file object here.
        if (bytes.length < 2 || bytes[0] != 0x30) {
            return false;
        }

        // Indefinite lengths require an end marker. Short lengths fit in the first octet.
        int length = Byte.toUnsignedInt(bytes[1]);
        if (length == 0x80) {
            return bytes.length >= 4
                    && bytes[bytes.length - 2] == 0
                    && bytes[bytes.length - 1] == 0;
        }
        if (length < 128) {
            return length + 2 == bytes.length;
        }

        // Bound the long-form length before reading its octets.
        int octets = length & 127;
        if (octets > 4 || bytes.length < 2 + octets) {
            return false;
        }

        long payload = 0;
        for (int i = 0; i < octets; i++) {
            payload = (payload << 8) | Byte.toUnsignedInt(bytes[2 + i]);
        }

        return 2 + octets + payload == bytes.length;
    }
}
