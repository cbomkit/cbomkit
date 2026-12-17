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
package org.pqca.detect.keys;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.pqca.detect.keys.EncodedObject.Encoding;
import org.pqca.files.FileContent;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Locates armored blocks, OpenSSH public-key lines and whole-file binary key material. */
final class EncodedObjects {
    @Nonnull
    private static final Pattern BLOCK_START =
            Pattern.compile(
                    "-----BEGIN ((?:[A-Z0-9 ]+ )?(?:KEY|CERTIFICATE)|PKCS7|CMS"
                            + "|(?:NEW )?CERTIFICATE REQUEST"
                            + "|PGP (?:PRIVATE|PUBLIC) KEY BLOCK)-----[ \\t]*");

    // MINA's AuthorizedKeyEntry accepts arbitrary prefixes and mishandles escaped quotes.
    // Match one options field so a command containing another key cannot supply the key.
    @Nonnull
    private static final String SSH_OPTION =
            "(?i:restrict|cert-authority|no-touch-required|verify-required"
                    + "|(?:no-)?(?:agent-forwarding|port-forwarding|pty|user-rc|x11-forwarding)"
                    + "|(?:command|environment|expiry-time|from|permitlisten|permitopen|principals|tunnel)"
                    + "=\"(?:[^\"\\\\]++|\\\\.)*+\")";

    @Nonnull
    private static final Pattern SSH_PUBLIC =
            Pattern.compile(
                    "[ \\t]*+(?:" + SSH_OPTION + "(?:," + SSH_OPTION + ")*+[ \\t]++)?+"
                            + "((?:ssh-|ecdsa-|sk-)[\\w.@-]++)[ \\t]++([A-Za-z0-9+/=]++)(?:[ \\t]|$)");

    @Nonnull private static final String SSH2_BEGIN = "---- BEGIN SSH2 PUBLIC KEY ----";
    @Nonnull private static final String SSH2_END = "---- END SSH2 PUBLIC KEY ----";
    @Nonnull private static final Pattern SSH2_HEADER = Pattern.compile("[\\p{Graph}&&[^:]]{1,64}:");
    @Nonnull private static final Pattern BASE64_LINE = Pattern.compile("[A-Za-z0-9+/=]++");

    private EncodedObjects() {}

    /** A candidate binary file. The decoder validates the entire structure before claiming it. */
    @Nonnull
    static Optional<EncodedObject> wholeFile(@Nonnull FileContent file) {
        byte[] bytes = file.bytes();
        // Both OpenPGP packet header formats set the high bit of the first octet.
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

    /** The armored blocks and OpenSSH public-key lines of a text file, in file order. */
    @Nonnull
    static List<EncodedObject> inText(@Nonnull FileContent file) {
        List<EncodedObject> objects = new ArrayList<>();
        StringBuilder block = new StringBuilder();
        @Nullable String label = null;
        int begin = 0;
        List<String> lines = file.lines();
        for (int index = 0; index < lines.size(); index++) {
            int line = index + 1;
            String text = lines.get(index);

            // A new SSH key can follow an unterminated PEM block.
            @Nullable EncodedObject ssh = sshKey(file, lines, index);
            if (ssh != null) {
                objects.add(ssh);
                index = ssh.lastLine() - 1;
                label = null;
                continue;
            }

            // A new header recovers from an unterminated block earlier in the file.
            Matcher header = BLOCK_START.matcher(text);
            if (header.matches()) {
                label = header.group(1);
                begin = line;
                block.setLength(0);
            } else if (text.contains("-----BEGIN ") && text.contains("\\n")) {
                addEscapedBlocks(objects, file, line, text);
                label = null;
                continue;
            }
            if (label == null) {
                continue;
            }
            block.append(text).append('\n');
            if (text.stripTrailing().equals("-----END " + label + "-----")) {
                objects.add(
                        new EncodedObject(
                                encoding(label),
                                label,
                                block.toString().getBytes(StandardCharsets.UTF_8),
                                file.location(begin),
                                line));
                label = null;
            }
        }
        return objects;
    }

    @Nullable
    private static EncodedObject sshKey(
            @Nonnull FileContent file, @Nonnull List<String> lines, int index) {
        String text = lines.get(index);
        if (text.startsWith(SSH2_BEGIN) && text.stripTrailing().equals(SSH2_BEGIN)) {
            return ssh2Block(file, lines, index);
        }
        if (!text.contains("ssh-") && !text.contains("ecdsa-")) {
            return null;
        }
        Matcher ssh = SSH_PUBLIC.matcher(text);
        if (!ssh.lookingAt()) {
            return null;
        }
        return new EncodedObject(
                Encoding.SSH_PUBLIC,
                ssh.group(1),
                ssh.group(2).getBytes(StandardCharsets.US_ASCII),
                file.location(index + 1),
                index + 1);
    }

    /** Locate the RFC 4716 blob without retaining headers, including empty and continued values. */
    @Nullable
    private static EncodedObject ssh2Block(
            @Nonnull FileContent file, @Nonnull List<String> lines, int start) {
        StringBuilder body = new StringBuilder();
        boolean continued = false;
        for (int i = start + 1; i < lines.size(); i++) {
            String text = lines.get(i).stripTrailing();
            if (text.equals(SSH2_BEGIN)) {
                return null;
            }
            if (continued || (body.isEmpty() && SSH2_HEADER.matcher(text).lookingAt())) {
                continued = text.endsWith("\\");
                continue;
            }
            if (text.equals(SSH2_END) && !body.isEmpty()) {
                return new EncodedObject(
                        Encoding.SSH_PUBLIC,
                        "",
                        body.toString().getBytes(StandardCharsets.US_ASCII),
                        file.location(start + 1),
                        i + 1);
            }
            if (!BASE64_LINE.matcher(text).matches()) {
                // Resume the outer scan so a broken block cannot hide a later entry.
                return null;
            }
            body.append(text);
        }
        return null;
    }

    /** Unescape line breaks only inside a complete block, keeping its source coordinates. */
    private static void addEscapedBlocks(
            @Nonnull List<EncodedObject> objects,
            @Nonnull FileContent file,
            int line,
            @Nonnull String text) {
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
            String block =
                    text.substring(header.start(), end + footer.length())
                            .replace("\\r\\n", "\n")
                            .replace("\\n", "\n");
            objects.add(
                    new EncodedObject(
                            encoding(label),
                            label,
                            block.getBytes(StandardCharsets.UTF_8),
                            file.location(line, header.start()),
                            line));
        }
    }

    /**
     * Whether the bytes are one ASN.1 sequence spanning the entire file. An indefinite length, which
     * BER allows for a streamed CMS container, is checked when the structure is parsed.
     */
    private static boolean spansWholeFile(@Nonnull byte[] bytes) {
        if (bytes.length < 2 || bytes[0] != 0x30) {
            return false;
        }
        int length = Byte.toUnsignedInt(bytes[1]);
        if (length == 0x80) {
            return bytes.length >= 4
                    && bytes[bytes.length - 2] == 0
                    && bytes[bytes.length - 1] == 0;
        }
        if (length < 128) {
            return length + 2 == bytes.length;
        }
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
