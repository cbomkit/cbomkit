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
package org.pqca.scan.file.detect.openpgp;

import static org.pqca.CliLogger.LOG;

import com.ibm.mapper.model.Sha256Fingerprint;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.apache.commons.io.input.BoundedInputStream;
import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.LiteralDataPacket;
import org.bouncycastle.bcpg.PacketTags;
import org.bouncycastle.bcpg.SignaturePacket;
import org.bouncycastle.openpgp.PGPCompressedData;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.util.io.StreamOverflowException;
import org.pqca.CliLogger;
import org.pqca.scan.file.material.ObservedOpenPgpSignature;
import org.pqca.scan.file.material.ObservedOpenPgpSignature.SignerRole;

/** Reads detached and inline document signatures, skipping the signed content. */
public final class OpenPgpSignatureDecoder {
    public static final int MAX_PACKETS = 256;
    private static final int MAX_EXPANDED_BYTES = 4 * 1024 * 1024;
    private static final int MAX_SIGNATURE_BYTES = 256 * 1024;

    /** A definite-length packet has one tag octet and at most five length octets. */
    public static final int MAX_PACKET_BYTES = MAX_SIGNATURE_BYTES + 6;

    private OpenPgpSignatureDecoder() {}

    /** A container signature value must hold exactly one binary signature packet. */
    @Nullable public static ObservedOpenPgpSignature decodePacket(
            @Nonnull byte[] bytes, @Nonnull DetectionLocation source, @Nonnull SignerRole role) {
        try (var packets = BCPGInputStream.wrap(new ByteArrayInputStream(bytes))) {
            // Do not treat a key ring, signed message or compressed data as a detached signature.
            if (packets.nextPacketTag() != PacketTags.SIGNATURE) {
                return null;
            }

            // The container supplies the boundary, even when packet framing is damaged.
            var signature = readSignature(packets, source, role);
            return packets.read() == -1 ? signature : null;
        } catch (IOException | RuntimeException unreadable) {
            return null;
        }
    }

    /** All signature and message blocks in one input share these limits. */
    static final class Limits {
        private int packets;
        private long remainingBytes = MAX_EXPANDED_BYTES;

        private boolean nextPacket(@Nonnull String path) {
            if (++packets == MAX_PACKETS + 1) {
                LOG.warn(
                        "{}: reading only the first {} OpenPGP message packets.",
                        CliLogger.escape(path),
                        MAX_PACKETS);
            }
            return packets <= MAX_PACKETS;
        }
    }

    @Nonnull
    static List<ObservedOpenPgpSignature> decode(
            @Nonnull byte[] bytes, @Nonnull DetectionLocation source, @Nonnull Limits limits) {
        if (limits.packets > MAX_PACKETS) {
            return List.of();
        }

        // A broken stream must not discard completed packets or affect the next armor block.
        var signatures = new ArrayList<ObservedOpenPgpSignature>();
        try (var input = PGPUtil.getDecoderStream(new ByteArrayInputStream(bytes))) {
            readPackets(BCPGInputStream.wrap(input), source, limits, false, signatures);
        } catch (StreamOverflowException exceeded) {
            LOG.warn(
                    "{}: OpenPGP decompression exceeds {} bytes.",
                    CliLogger.escape(source.filePath()),
                    MAX_EXPANDED_BYTES);
        } catch (IOException | PGPException | RuntimeException unreadable) {
            // Framing or compression errors leave no reliable boundary for the next packet.
        }
        return signatures;
    }

    private static void readPackets(
            @Nonnull BCPGInputStream packets,
            @Nonnull DetectionLocation source,
            @Nonnull Limits limits,
            boolean compressed,
            @Nonnull List<ObservedOpenPgpSignature> signatures)
            throws IOException, PGPException {
        // Count malformed packets, literal data and one-pass headers as well as signatures.
        int tag;
        while ((tag = packets.nextPacketTag()) != -1 && limits.nextPacket(source.filePath())) {
            // Only a complete Signature packet declares a finding. Do not enter key rings
            // or encrypted messages, or try to interpret the contents of a literal packet.
            switch (tag) {
                case PacketTags.SIGNATURE -> {
                    var signature = readSignature(packets, source, SignerRole.DOCUMENT);
                    if (signature != null) {
                        signatures.add(signature);
                    }
                }
                case PacketTags.MARKER, PacketTags.PADDING, PacketTags.ONE_PASS_SIGNATURE ->
                        packets.readPacket();
                case PacketTags.LITERAL_DATA -> {
                    var literal = (LiteralDataPacket) packets.readPacket();
                    literal.getInputStream().transferTo(OutputStream.nullOutputStream());
                }
                case PacketTags.COMPRESSED_DATA -> {
                    if (compressed || limits.remainingBytes == 0) {
                        return;
                    }
                    readCompressed(packets, source, limits, signatures);
                }
                default -> {
                    return;
                }
            }
        }
    }

    private static void readCompressed(
            @Nonnull BCPGInputStream packets,
            @Nonnull DetectionLocation source,
            @Nonnull Limits limits,
            @Nonnull List<ObservedOpenPgpSignature> signatures)
            throws IOException, PGPException {
        // Bouncy Castle limits the output of one decompressor. Charge even a failed read
        // against the remaining allowance for the other blocks in this file.
        var compressed = new PGPCompressedData(packets);
        var input =
                BoundedInputStream.builder()
                        .setInputStream(compressed.getDataStream(limits.remainingBytes))
                        .get();
        try (input) {
            readPackets(BCPGInputStream.wrap(input), source, limits, true, signatures);

            // If an inner packet stopped the walk, skip to the outer packet's boundary.
            compressed.getInputStream().transferTo(OutputStream.nullOutputStream());
        } finally {
            limits.remainingBytes -= input.getCount();
        }
    }

    @Nullable private static ObservedOpenPgpSignature readSignature(
            @Nonnull BCPGInputStream packets,
            @Nonnull DetectionLocation source,
            @Nonnull SignerRole role)
            throws IOException {
        // Isolate the body before decoding. A failed subpacket read can otherwise leave
        // the stream inside the damaged signature, hiding later signers.
        var input = new DataInputStream(packets);
        long length = signatureLength(input);
        if (length > MAX_SIGNATURE_BYTES) {
            // A random binary prefix can also declare a huge length. Warn only if it fits.
            input.skipNBytes(length);
            LOG.warn(
                    "{}: skipping OpenPGP signature over {} bytes.",
                    CliLogger.escape(source.filePath()),
                    MAX_SIGNATURE_BYTES);
            return null;
        }
        byte[] body = new byte[(int) length];
        input.readFully(body);

        // The entire packet body identifies copies across binary and armored encodings.
        try {
            var packet = SignaturePacket.fromByteArray(body);
            return isDocumentSignature(packet)
                    ? ObservedOpenPgpSignature.from(
                            packet, Sha256Fingerprint.of(body), source, role)
                    : null;
        } catch (IOException | RuntimeException unreadable) {
            // The next packet still has its own boundary.
            return null;
        }
    }

    private static boolean isDocumentSignature(@Nonnull SignaturePacket packet) {
        // Exclude certifications, key bindings and revocations even when detached.
        if (packet.getSignatureType() != PGPSignature.BINARY_DOCUMENT
                && packet.getSignatureType() != PGPSignature.CANONICAL_TEXT_DOCUMENT) {
            return false;
        }

        // Bouncy Castle can decode a missing multi-precision integer as zero at EOF.
        var integers = packet.getSignature();
        return integers == null
                ? packet.getSignatureBytes().length > 0
                : Arrays.stream(integers).allMatch(integer -> integer.getValue().signum() > 0);
    }

    /** RFC 9580 section 4.2: a signature, unlike literal data, has a definite length. */
    private static long signatureLength(@Nonnull DataInputStream input) throws IOException {
        // Legacy headers encode the number of length octets in their two low bits.
        int header = input.readUnsignedByte();
        if ((header & 0x80) == 0) {
            throw new IOException("Invalid OpenPGP packet header");
        }
        if ((header & 0x40) == 0) {
            return switch (header & 3) {
                case 0 -> input.readUnsignedByte();
                case 1 -> input.readUnsignedShort();
                case 2 -> Integer.toUnsignedLong(input.readInt());
                default -> throw new IOException("Indeterminate OpenPGP signature length");
            };
        }

        // Current headers use a one-, two- or five-octet length.
        int first = input.readUnsignedByte();
        if (first < 192) {
            return first;
        }
        if (first <= 223) {
            return ((first - 192) << 8) + input.readUnsignedByte() + 192;
        }
        if (first == 255) {
            return Integer.toUnsignedLong(input.readInt());
        }
        throw new IOException("Partial OpenPGP signature length");
    }
}
