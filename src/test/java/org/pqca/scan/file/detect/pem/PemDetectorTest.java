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
package org.pqca.scan.file.detect.pem;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.fixture.Pkcs7Bundles.pem;
import static org.pqca.scan.file.detect.DetectorTestSupport.*;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PublicKey;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;

class PemDetectorTest {
    @Test
    void embeddedBlocksReportTheOuterLocationWithoutClaimingLocalLines() {
        // The enclosing field is later in the file than any line in the decoded block.
        String decoded = "before\n" + pem("PUBLIC KEY", EC_PUBLIC_KEY) + "after\n";
        var outer = FileContent.ofText("config", "\n".repeat(12) + "key: ...");
        var content =
                outer.embedded(
                        decoded.getBytes(StandardCharsets.UTF_8),
                        FindingLocation.line(13).atColumn(5));

        // The parent context is responsible for covering the original value.
        var findings = detect(new PemDetector(), content);
        assertEquals(1, findings.nodes().size());
        var key = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
        assertEquals(13, key.getDetectionContext().lineNumber());
        assertFalse(findings.claimed(2));
    }

    @Test
    void pemBlocksAreLocatedAtTheirHeaderAndClaimTheirLines() {
        // Surround the PEM block with unrelated text to expose off-by-one errors.
        String text = "intro\n\n" + pem("PUBLIC KEY", EC_PUBLIC_KEY) + "after\n";
        Findings findings = detect(new PemDetector(), FileContent.ofText("keys/a.pem", text));
        PublicKey key = (PublicKey) findings.nodes().getFirst();
        assertEquals(3, key.getDetectionContext().lineNumber());
        assertEquals("DER", key.getKeyFormat().orElseThrow());
        assertArrayEquals(EC_PUBLIC_KEY, key.getPublicKeyContent().orElseThrow());

        // Check both block boundaries and the adjacent lines.
        int last = text.lines().toList().indexOf("-----END PUBLIC KEY-----") + 1;
        assertFalse(findings.claimed(2));
        assertTrue(findings.claimed(3));
        assertTrue(findings.claimed(last));
        assertFalse(findings.claimed(last + 1));
    }

    @Test
    void escapedBlocksShareOnePhysicalLineAndKeepTheirHeaderOffsets() {
        // Place two copies of the key on one physical line.
        String escaped = pem("PUBLIC KEY", EC_PUBLIC_KEY).replace("\n", "\\n");
        String line = "keys = [\"" + escaped + "\", \"" + escaped + "\"]";
        Findings findings =
                detect(
                        new PemDetector(),
                        FileContent.ofText("config.py", "# keys\n" + line + "\nafter\n"));

        // Verify that each header keeps its own column.
        assertEquals(2, findings.nodes().size());
        var first = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
        var second = assertInstanceOf(PublicKey.class, findings.nodes().getLast());
        assertEquals(2, first.getDetectionContext().lineNumber());
        assertEquals(line.indexOf(escaped), first.getDetectionContext().offSet());
        assertEquals(line.lastIndexOf(escaped), second.getDetectionContext().offSet());
        assertFalse(findings.claimed(1));
        assertTrue(findings.claimed(2));
        assertFalse(findings.claimed(3));
    }

    @Test
    void jsonEscapesPreserveTheCertificateAndTheOriginalMarkerPosition() throws Exception {
        // Generate a certificate whose base64 text exercises both JSON escapes.
        String block;
        do {
            block = pem("CERTIFICATE", Pkcs7Bundles.certificate("json").getEncoded());
        } while (!block.contains("/") || !block.contains("+"));

        // Write the same block with three different spellings of its contents.
        String escaped = block.replace("\n", "\\n");
        String json =
                """
                {
                  "first": "%s",
                  "second": "%s",
                  "third": "%s"
                }
                """
                        .formatted(
                                escaped,
                                escaped.replace("/", "\\/"),
                                escaped.replace("+", "\\u002B"));

        // All three spellings must identify the same certificate.
        Findings findings = detect(new PemDetector(), FileContent.ofText("keys.json", json));
        assertEquals(3, findings.nodes().size());
        assertEquals(1, identities(findings).stream().distinct().count());

        // Compare offsets with the original JSON before unescaping.
        for (int i = 0; i < 3; i++) {
            var location = ((Certificate) findings.nodes().get(i)).getDetectionContext();
            assertEquals(i + 2, location.lineNumber());
            assertEquals(json.lines().toList().get(i + 1).indexOf("-----BEGIN"), location.offSet());
        }
    }

    @Test
    void incompleteAndInvalidLiteralsDoNotClaimLinesOrHideLaterKeys() {
        // Construct incomplete, mismatched and undecodable blocks alongside a valid key.
        String header = "-----BEGIN PUBLIC KEY-----\\n";
        String invalid = header + "AAAA\\n-----END PUBLIC KEY-----";
        String escaped = pem("PUBLIC KEY", EC_PUBLIC_KEY).replace("\n", "\\n");
        String mismatched = escaped.replace("END PUBLIC KEY", "END PRIVATE KEY");

        String text =
                """
                String header = "%s";
                String invalid = "%s";
                String mismatched = "%s";
                String[] keys = {"%s", "%s", "%s"};
                """
                        .formatted(
                                header,
                                invalid,
                                mismatched,
                                header,
                                invalid.replace("AAAA", "\\q"),
                                escaped);

        // Only the valid literal should reserve a source line.
        Findings findings = detect(new PemDetector(), FileContent.ofText("Keys.java", text));
        assertEquals(1, findings.nodes().size());
        assertFalse(findings.claimed(1));
        assertFalse(findings.claimed(2));
        assertFalse(findings.claimed(3));
        assertTrue(findings.claimed(4));
    }

    @Test
    void truncatedAndUnterminatedBlocksAreSkipped() {
        String broken = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
        String open =
                "-----BEGIN PUBLIC KEY-----\n" + Base64.getEncoder().encodeToString(EC_PUBLIC_KEY);
        assertEquals(
                List.of(), detect(new PemDetector(), FileContent.ofText("a.pem", broken)).nodes());
        assertEquals(
                List.of(), detect(new PemDetector(), FileContent.ofText("b.pem", open)).nodes());
        assertFalse(detect(new PemDetector(), FileContent.ofText("a.pem", broken)).claimed(1));
    }

    @Test
    void aNewHeaderRecoversFromAnUnterminatedBlock() {
        String text = "-----BEGIN PUBLIC KEY-----\nAAAA\n" + pem("PUBLIC KEY", EC_PUBLIC_KEY);
        List<INode> nodes = detect(new PemDetector(), FileContent.ofText("a.pem", text)).nodes();

        assertEquals(1, nodes.size());
        assertEquals(3, ((PublicKey) nodes.getFirst()).getDetectionContext().lineNumber());
    }

    @Test
    void theLegacyX509LabelRejectsBundlesWithoutHidingLaterCertificates() throws Exception {
        // Use the same bundle under the legacy and ordinary certificate labels.
        var ca = Pkcs7Bundles.certificate("ca");
        byte[] bundle = Pkcs7Bundles.der(List.of(ca.toASN1Structure()));
        String legacy = pem("X509 CERTIFICATE", bundle);
        String ordinary = pem("CERTIFICATE", bundle);
        var file = FileContent.ofText("chain.pem", legacy + ordinary);

        // Reject the legacy block without losing the next block's source location.
        Findings findings = detect(new PemDetector(), file);
        int secondLine = (int) legacy.lines().count() + 1;
        assertFalse(findings.claimed(1));
        assertTrue(findings.claimed(secondLine));
        assertEquals(1, findings.nodes().size());
        var certificate = assertInstanceOf(Certificate.class, findings.nodes().getFirst());
        assertEquals(secondLine, certificate.getDetectionContext().lineNumber());
    }

    @Test
    void certificatesAreMappedWithBothRelationships() throws Exception {
        String text = new String(resource("ec-certificate.pem"), StandardCharsets.US_ASCII);
        Certificate certificate =
                (Certificate)
                        detect(new PemDetector(), FileContent.ofText("c.pem", text))
                                .nodes()
                                .getFirst();
        assertEquals("PEM", certificate.getCertificateFormat().orElseThrow());

        // RFC 2253 reverses the certificate's attribute order.
        assertEquals("O=Example,CN=cbomkit test", certificate.getSubjectName().orElseThrow());
        assertTrue(certificate.getSubjectPublicKey().isPresent());
        assertEquals(
                "1.2.840.10045.4.3.2",
                certificate
                        .getSignatureAlgorithm()
                        .orElseThrow()
                        .getChildren()
                        .get(Oid.class)
                        .asString());
    }
}
