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
package org.pqca.scan.file.detect.rpm;

import static org.pqca.CliLogger.LOG;
import static org.pqca.scan.file.detect.openpgp.OpenPgpSignatureDecoder.MAX_PACKETS;
import static org.pqca.scan.file.detect.openpgp.OpenPgpSignatureDecoder.MAX_PACKET_BYTES;

import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.nio.ByteBuffer;
import java.util.Base64;
import java.util.HashSet;
import java.util.TreeSet;
import org.pqca.CliLogger;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.MaterialContext;
import org.pqca.scan.file.detect.openpgp.OpenPgpSignatureDecoder;
import org.pqca.scan.file.material.ObservedOpenPgpSignature.SignerRole;

/** Reads OpenPGP signatures on the package header from the RPM v4 and v6 signature tags. */
final class RpmSignatureParser {
    private static final int LEAD_SIZE = 96;
    private static final int ENTRY_SIZE = 16;
    private static final int MAX_ENTRIES = 32; // librpm's limit for a signature header.
    private static final int MAX_BASE64_BYTES = 4 * ((MAX_PACKET_BYTES + 2) / 3);
    private static final int HEADER_SIGNATURES = 62;
    private static final int DSA = 267;
    private static final int RSA = 268;
    private static final int OPENPGP = 278;
    private static final int BIN = 7;
    private static final int STRING_ARRAY = 8;

    private RpmSignatureParser() {}

    static void parse(@Nonnull FileContent file, @Nonnull MaterialContext context) {
        // The signature header follows the lead. Other headers can reuse the same tag numbers.
        if (file.bytes().length < LEAD_SIZE + 16) {
            return;
        }
        var header = ByteBuffer.wrap(file.bytes()).position(LEAD_SIZE);
        if (header.getLong() != 0x8eade80100000000L) {
            return;
        }
        int entries = header.getInt();
        int size = header.getInt();
        if (entries < 2
                || entries > MAX_ENTRIES
                || size < ENTRY_SIZE
                || size > header.remaining() - entries * ENTRY_SIZE) {
            return;
        }

        // The first entry points to the region trailer. Neither the trailer nor padding is data.
        int start = header.position() + entries * ENTRY_SIZE;
        if (header.getInt() != HEADER_SIGNATURES || header.getInt() != BIN) {
            return;
        }
        int trailer = header.getInt();
        if (trailer < 0 || trailer > size - ENTRY_SIZE || header.getInt() != ENTRY_SIZE) {
            return;
        }
        var index = header.slice(header.position(), start - header.position());
        readEntries(index, header.slice(start, trailer), file.location(), context);
    }

    private static void readEntries(
            @Nonnull ByteBuffer index,
            @Nonnull ByteBuffer data,
            @Nonnull DetectionLocation source,
            @Nonnull MaterialContext context) {
        // Every tag bounds the previous value, even if its type is unknown. Read entries
        // independently: a malformed entry may point at the same offset as a readable one.
        var offsets = new TreeSet<Integer>();
        offsets.add(data.limit());
        for (int pos = 8; pos < index.limit(); pos += ENTRY_SIZE) {
            offsets.add(index.getInt(pos));
        }

        // A v4 BIN contains one packet. A v6 STRING_ARRAY holds one per base64 string.
        int packets = 0;
        var seen = new HashSet<String>();
        while (index.hasRemaining()) {
            int tag = index.getInt();
            int type = index.getInt();
            int offset = index.getInt();
            int count = index.getInt();
            int values =
                    switch (tag) {
                        case DSA, RSA -> type == BIN ? 1 : 0;
                        case OPENPGP -> type == STRING_ARRAY ? count : 0;
                        default -> 0;
                    };
            if (values <= 0 || count <= 0 || offset < 0 || offset >= data.limit()) {
                continue;
            }
            var value = data.slice(offset, offsets.higher(offset) - offset);
            if (count > value.remaining()) {
                continue;
            }

            // Count malformed values and compatibility copies against the same package limit.
            for (int i = 0; i < values && value.hasRemaining(); i++) {
                if (++packets > MAX_PACKETS) {
                    LOG.warn(
                            "{}: reading only the first {} RPM signature values.",
                            CliLogger.escape(source.filePath()),
                            MAX_PACKETS);
                    return;
                }
                byte[] packet = type == BIN ? readBinary(value, count) : readBase64(value);
                if (packet == null) {
                    continue;
                }

                // RPM can repeat a packet in both encodings. Report each body once per input.
                var signature =
                        OpenPgpSignatureDecoder.decodePacket(packet, source, SignerRole.RPM_HEADER);
                if (signature != null
                        && seen.add(signature.signature().getIdentity().orElseThrow())) {
                    context.addOpenPgpSignature(signature, FindingLocation.wholeFile());
                }
            }
        }
    }

    @Nullable private static byte[] readBinary(@Nonnull ByteBuffer value, int length) {
        if (length > MAX_PACKET_BYTES) {
            return null;
        }
        byte[] packet = new byte[length];
        value.get(packet);
        return packet;
    }

    @Nullable private static byte[] readBase64(@Nonnull ByteBuffer value) {
        // Advance past the terminator even when the string is malformed.
        int start = value.position();
        while (value.hasRemaining()) {
            if (value.get() != 0) {
                continue;
            }

            // Bound the allocation before copying or decoding the string.
            int length = value.position() - start - 1;
            if (length == 0 || length > MAX_BASE64_BYTES) {
                return null;
            }
            var encoded = new byte[length];
            value.get(start, encoded);
            try {
                return Base64.getDecoder().decode(encoded);
            } catch (IllegalArgumentException malformed) {
                return null;
            }
        }
        return null;
    }
}
