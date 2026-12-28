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

import static org.bouncycastle.util.Arrays.concatenate;
import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.fixture.OpenPgpSignatures.*;
import static org.pqca.fixture.RpmPackages.*;
import static org.pqca.scan.file.detect.DetectorTestSupport.*;

import com.ibm.mapper.model.material.SignatureMaterial;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import org.bouncycastle.bcpg.CompressionAlgorithmTags;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.pqca.CliLogger;
import org.pqca.scan.file.detect.FileContent;

class RpmSignatureDetectorTest {
    private static byte[] packet;
    private static String encoded;

    @BeforeAll
    static void sign() throws Exception {
        packet = detached(legacyKey().getPGPSecretKeyRing().getSecretKey()).getEncoded();
        encoded = Base64.getEncoder().encodeToString(packet);
    }

    @Test
    void rejectsInvalidLeadsAndSignatureRegionsWithoutClaimingTheFile() {
        // Keep a complete packet behind a corrupt intro, index or region descriptor.
        var good = rpm(4, binary(268, packet));
        for (var bad :
                List.of(
                        Arrays.copyOf(good, 95),
                        Arrays.copyOf(good, 111),
                        Arrays.copyOf(good, INDEX + 31),
                        change(good, 0, 0),
                        change(good, 96, 0),
                        change(good, 104, -1),
                        change(good, 104, 0x10000002),
                        change(good, 108, Integer.MAX_VALUE),
                        change(good, 108, packet.length),
                        change(good, INDEX, 63),
                        change(good, INDEX + 8, -1),
                        change(good, INDEX + 12, 0))) {
            var findings = read(bad);
            assertTrue(findings.nodes().isEmpty());
            assertFalse(findings.claimed(1));
        }
    }

    @Test
    void damagedEntriesDoNotHideALaterPacketOrReadIntoAnotherTag() {
        // A bad v4 tag must not interfere with an independent v6 array.
        var good = rpm(6, binary(268, packet), strings(278, encoded));
        for (var bad :
                List.of(
                        change(good, INDEX + 20, 8),
                        change(good, INDEX + 24, -1),
                        change(good, INDEX + 24, packet.length),
                        change(good, INDEX + 24, Integer.MAX_VALUE),
                        change(good, INDEX + 28, 0),
                        change(good, INDEX + 28, Integer.MAX_VALUE),
                        change(good, INDEX + 28, packet.length + 1))) {
            assertEquals(2, read(bad).nodes().size());
        }

        // Neither a missing terminator nor an inflated count can borrow bytes from another tag.
        var unterminated = new Tag(278, 8, 1, encoded.getBytes(StandardCharsets.US_ASCII));
        var inflated = new Tag(278, 8, 2, new byte[] {'!', 0});
        assertFalse(read(rpm(6, unterminated, binary(999, new byte[8]))).claimed(1));
        assertFalse(read(rpm(6, inflated, strings(999, encoded))).claimed(1));
        assertFalse(read(rpm(6, binary(278, packet))).claimed(1));
        assertFalse(read(rpm(4, strings(268, encoded))).claimed(1));
    }

    @Test
    void ignoresLegacyPayloadAndFileSignaturesAndEmbeddedMessages() throws Exception {
        // Even real packets outside the supported header tags cannot claim a package.
        var other =
                rpm(
                        4,
                        strings(274, encoded),
                        strings(276, encoded),
                        binary(1002, packet),
                        binary(1005, packet));
        assertFalse(read(concatenate(other, packet)).claimed(1));

        // Each supported value must hold exactly one binary signature packet.
        for (var bytes :
                List.of(
                        armor(packet),
                        literal(packet),
                        compress(packet, CompressionAlgorithmTags.ZIP),
                        concatenate(packet, packet))) {
            assertFalse(read(rpm(4, binary(267, bytes))).claimed(1));
        }
    }

    @Test
    void enforcesIndexAndPacketSizeLimitsWithoutDroppingReadableSiblings() {
        // The region descriptor counts toward librpm's 32-entry maximum.
        var tags = new Tag[31];
        tags[0] = binary(268, packet);
        for (int i = 1; i < tags.length; i++) {
            tags[i] = binary(300 + i, new byte[1]);
        }
        assertTrue(read(rpm(4, tags)).claimed(1));
        var excess = Arrays.copyOf(tags, 32);
        excess[31] = binary(999, new byte[1]);
        assertFalse(read(rpm(4, excess)).claimed(1));

        // Both encodings exceed the packet limit. A following string still has its own boundary.
        var large = new byte[256 * 1024 + 16];
        var array = strings(278, Base64.getEncoder().encodeToString(large), encoded);
        assertEquals(2, read(rpm(6, binary(268, large), array)).nodes().size());
    }

    @Test
    void compatibilityCopiesCountOnceAndMalformedValuesDoNotHideLaterSigners() throws Exception {
        // Keep the earlier copy and recover after both invalid base64 and broken packet framing.
        var other = detached(legacyKey().getPGPSecretKeyRing().getSecretKey()).getEncoded();
        var array = strings(278, encoded, "!", "wv8=", Base64.getEncoder().encodeToString(other));
        var findings = read(rpm(6, binary(268, packet), array));
        assertTrue(findings.claimed(1));
        assertEquals(
                2, findings.nodes().stream().filter(SignatureMaterial.class::isInstance).count());
        assertEquals(4, findings.nodes().size());
    }

    @Test
    void countsMalformedValuesAcrossBinaryAndArrayTagsAndWarnsOnce() throws Exception {
        // One damaged BIN and 254 damaged strings leave room for exactly one signer.
        var values = new String[257];
        Arrays.fill(values, "!");
        values[254] = encoded;
        values[255] =
                Base64.getEncoder()
                        .encodeToString(
                                detached(legacyKey().getPGPSecretKeyRing().getSecretKey())
                                        .getEncoded());
        var bytes = rpm(6, binary(268, new byte[] {0}), strings(278, values));
        var warnings = new StringWriter();
        var findings = CliLogger.LOG.withWriter(new PrintWriter(warnings), () -> read(bytes));
        assertEquals(2, findings.nodes().size());
        assertEquals(1, warnings.toString().lines().count());
        assertTrue(warnings.toString().contains("256"));
    }

    private static byte[] change(byte[] bytes, int offset, int value) {
        return ByteBuffer.wrap(bytes.clone()).putInt(offset, value).array();
    }

    private static Findings read(byte[] bytes) {
        return detect(new RpmSignatureDetector(), FileContent.ofBytes("package.rpm", bytes));
    }
}
