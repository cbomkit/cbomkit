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

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.scan.file.detect.DetectorTestSupport.*;

import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.DetectorChain;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FileContext;
import org.pqca.scan.file.detect.credentials.Confidence;
import org.pqca.scan.file.detect.credentials.CredentialDetector;
import org.pqca.scan.file.detect.openssl.OpenSslConfigDetector;

class WireGuardDetectorTest {
    private static final String KEY =
            Base64.getEncoder()
                    .encodeToString(
                            "0123456789abcdefABCDEFGHIJKLMNOP".getBytes(StandardCharsets.US_ASCII));
    private final WireGuardDetector detector = new WireGuardDetector();

    @Test
    void valuesNeedTheExactLengthEncodingAndSection() {
        // Only the last base64 digit differs: the two unused bits must be zero.
        String prefix = "A".repeat(42);
        String valid = prefix + "E=";
        String config =
                """
                [Interface]
                PublicKey = %1$s
                PrivateKey = %1$s
                [Peer]
                PrivateKey = %1$s
                PublicKey = %2$sF=
                PublicKey = %2$sE
                PublicKey = %2$s==
                PublicKey = %1$sAAAA
                PublicKey = %2$s!=
                PublicKey
                PublicKey =
                PresharedKey = %1$s
                """
                        .formatted(valid, prefix)
                        .replace("\n", "\r\n");

        // Malformed values neither hide nor claim the readable ones.
        Findings findings = detect(detector, FileContent.ofText("wg0.conf", config));
        assertEquals(2, findings.nodes().size());
        assertInstanceOf(PrivateKey.class, findings.nodes().getFirst());
        assertInstanceOf(SecretKey.class, findings.nodes().getLast());
        for (int line = 1; line <= 13; line++) {
            assertEquals(line == 3 || line == 13, findings.claimed(line), "line " + line);
        }
    }

    @Test
    void onlyWireGuardSectionsAndAsciiNamesIdentifyKeys() {
        // Even a later foreign section rules out the entire configuration.
        for (String other :
                List.of(
                        "PublicKey = " + KEY,
                        "id = 1\n[Peer]\nPublicKey = " + KEY,
                        "[Peer]\nPublicKey = " + KEY + "\n[Server]\n",
                        "# [Peer]\nPublicKey = " + KEY,
                        "[Peer]\nPublic\u212Aey = " + KEY, // Kelvin sign
                        "[Peer]\nPublicKey = " + "A".repeat(100_000))) {
            var findings = detect(detector, FileContent.ofText("wg0.conf", other));
            assertTrue(findings.nodes().isEmpty());
            assertFalse(findings.claimed(2));
        }
    }

    @Test
    void bareCarriageReturnsAreWhitespaceWithinAnLfDelimitedLine() {
        // A CR cannot terminate a comment or split an assignment across two lines.
        String text =
                "# header\r\r\n[ PeEr ]\n# disabled\rPublicKey="
                        + KEY
                        + "\n\rPub licKey = "
                        + KEY.substring(0, 12)
                        + "\r"
                        + KEY.substring(12)
                        + "\n# token = AK"
                        + "IA"
                        + "BCDEFGHIJK7253QZ";
        var findings = scan(FileContent.ofText("peers", text));

        // Neither the key nor its coverage should shift onto the independent credential.
        assertEquals(2, findings.nodes().size());
        var peer = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
        assertEquals(4, peer.getDetectionContext().lineNumber());
        assertFalse(findings.claimed(3));
        var credential = assertInstanceOf(Credential.class, findings.nodes().getLast());
        assertEquals(5, credential.getDetectionContext().lineNumber());
    }

    @Test
    void onlyTheDecodedValuesSuppressLowConfidenceCredentials() throws Exception {
        // Confirm that both assignments trigger the generic rule before adding the detector.
        var file =
                FileContent.ofText(
                        "tunnel",
                        "[Interface]\nPrivateKey = " + KEY + "\n[Peer]\nPresharedKey = " + KEY);
        var credentials = new CredentialDetector(Confidence.LOW);
        var baseline = detect(credentials, file);
        assertEquals(
                List.of("generic-api-key", "generic-api-key"),
                baseline.nodes().stream().map(INode::asString).toList());

        // Credential suppression is independent of the order in which detectors contribute.
        List<Detector<? super Detector.Findings>> detectors = List.of(detector, credentials);
        for (var order : List.of(detectors, detectors.reversed())) {
            var context = new FileContext(file);
            new DetectorChain(order).detect(context);
            var nodes = context.evaluate();
            assertEquals(2, nodes.size());
            assertInstanceOf(PrivateKey.class, nodes.getFirst());
            assertInstanceOf(SecretKey.class, nodes.getLast());
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aCredentialOnAKeyLineStillProtectsItsSupportingSecret(boolean insideKey) throws Exception {
        // Put the same vendor match either inside the spaced key or in its trailing comment.
        String token = "AK" + "IA" + "BCDEFGHIJK7253QZ";
        String assignment =
                insideKey
                        ? token + " " + KEY.substring(token.length())
                        : KEY + " # aws_access_key_id = " + token;
        String value = "q7Xk2Lm9Rt4Vb8Nz3Wc6";
        String text =
                """
                [Interface]
                PrivateKey = %s
                CipherString = aws_secret_access_key = %s
                MinProtocol = TLSv1.3
                """
                        .formatted(assignment, value + new StringBuilder(value).reverse());

        // The credential detector should find the token and its supporting line in both cases.
        var file = FileContent.ofText("openssl.cnf", text);
        var credentials = new CredentialDetector(Confidence.DEFAULT);
        var baseline = detect(credentials, file);
        assertEquals("aws-access-token", baseline.nodes().getFirst().asString());
        assertTrue(baseline.claimed(3));
        List<Detector<? super Detector.Findings>> detectors =
                List.of(detector, credentials, new OpenSslConfigDetector());

        // Only the comment's credential is independent of the key.
        for (var order : List.of(detectors, detectors.reversed())) {
            var context = new FileContext(file);
            new DetectorChain(order).detect(context);
            var nodes = context.evaluate();
            assertEquals(insideKey ? 2 : 3, nodes.size());
            assertInstanceOf(PrivateKey.class, nodes.getFirst());
            if (!insideKey) {
                assertEquals(
                        "aws-access-token",
                        assertInstanceOf(Credential.class, nodes.get(1)).asString());
            }

            // Even a suppressed match must keep its supporting secret out of the report.
            assertTrue(context.covered(3));
            var config = assertInstanceOf(Configuration.class, nodes.getLast());
            assertEquals(
                    List.of(
                            new Configuration.Setting(
                                    List.of("Interface"), "MinProtocol", "TLSv1.3", 4)),
                    config.getSettings());
        }
    }
}
