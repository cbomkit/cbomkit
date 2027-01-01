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
package org.pqca.scan.file.detect.jar;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.fixture.CmsSignatures.*;
import static org.pqca.scan.file.detect.DetectorTestSupport.detect;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.material.SignatureMaterial;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.bouncycastle.asn1.ASN1Encoding;
import org.junit.jupiter.api.Test;
import org.pqca.CliLogger;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.FileDetectors;
import org.pqca.scan.file.FileScanOptions;
import org.pqca.scan.file.ScanCoverage;
import org.pqca.scan.file.ScanCoverage.Target;
import org.pqca.scan.file.detect.FileContent;

class JarSignatureDetectorTest {
    private static final String VERSION = "Signature-Version: 1.0\n";
    private static final String HASH = Base64.getEncoder().encodeToString(new byte[32]);
    private static final String HEADER = "SHA-256-Digest-Manifest: " + HASH + "\n";

    @Test
    void requiresASignatureFileInMetaInfAndAVersionHeader() {
        // Similar paths and manifest files cannot claim a digest declaration.
        for (String path :
                List.of(
                        "A.SF",
                        "not-META-INF/A.SF",
                        "META-INF/sub/A.SF",
                        "META-INF/.SF",
                        "META-INF/A.SF.txt",
                        "META-INF/MANIFEST.MF")) {
            var file = FileContent.ofText(path, VERSION + HEADER);
            assertFalse(detect(new JarSignatureDetector(), file).claimed(2), path);
        }

        // Only a supported signature file version at the start enables parsing.
        for (String first : List.of("Manifest-Version: 1.0", "Signature-Version: 2.0", "")) {
            var file = FileContent.ofText("META-INF/A.SF", first + "\n" + HEADER);
            assertFalse(detect(new JarSignatureDetector(), file).claimed(2));
        }
    }

    @Test
    void claimsOnlyReadableWholeManifestDeclarationsAndTheirContinuations() {
        // Include aliases, unsupported hashes and other digest scopes in the same file.
        String text =
                String.join(
                        "\r\n",
                        "Signature-Version: 1.0",
                        "SHA-256-Digest-Manifest-Main-Attributes: " + HASH,
                        "SHA-512-Digest-Manifest: " + HASH,
                        "Unknown-Digest-Manifest: " + HASH,
                        "sHa256-dIgEsT-mAnIfEsT: " + HASH.substring(0, 20),
                        " " + HASH.substring(20),
                        "SHA-256-Digest-Manifest: " + HASH,
                        "",
                        "Name: a.txt",
                        "SHA-256-Digest: " + HASH,
                        "SHA-384-Digest-Manifest: "
                                + Base64.getEncoder().encodeToString(new byte[48]));
        var file = FileContent.ofText("app/meta-inf/a.Sf", text);
        var findings = detect(new JarSignatureDetector(), file);

        // Without a signature block, the digest remains a candidate and publishes nothing.
        assertTrue(findings.nodes().isEmpty());
        for (int line = 1; line <= 11; line++) {
            assertEquals(line == 5 || line == 6, findings.claimed(line), "line " + line);
        }
    }

    @Test
    void limitsPhysicalLinesAndNeverAcceptsATruncatedFold() throws Exception {
        // Malformed headers count. Line 256 is readable unless the next line continues it.
        String prefix = VERSION + "broken\n".repeat(254) + HEADER;
        for (String tail : List.of("", " trailing\n", "other: ignored\n")) {
            var file = FileContent.ofText("META-INF/A.SF", prefix + tail);
            var log = new StringWriter();
            var findings =
                    CliLogger.LOG.withWriter(
                            new PrintWriter(log), () -> detect(new JarSignatureDetector(), file));
            assertEquals(!tail.startsWith(" "), findings.claimed(256));
            assertEquals(tail.isEmpty() ? 0 : 1, log.toString().lines().count());
        }

        // An entire declaration beyond the limit is also ignored.
        var file = FileContent.ofText("META-INF/A.SF", VERSION + "broken\n".repeat(255) + HEADER);
        assertFalse(detect(new JarSignatureDetector(), file).claimed(257));
    }

    @Test
    void resolvesInEitherOrderAndRejectsAmbiguousOrEmbeddedMatches() throws Exception {
        // Feed paths directly so case collisions also work on case-insensitive file systems.
        var signed = sign(false, List.of(), signer("one", "secp256r1", "SHA256withECDSA", false));
        var bytes = encode(signed, ASN1Encoding.DER);
        var block = FileContent.ofBytes("META-INF/ONE.EC", bytes);
        var sf = FileContent.ofText("META-INF/ONE.SF", VERSION + HEADER);
        var other = FileContent.ofText("META-INF/one.sf", VERSION + HEADER);
        assertEquals(2, digestCount(sf, block));
        assertEquals(2, digestCount(block, sf));
        assertEquals(1, digestCount(block, sf, other));

        // A CMS object in a text field or an unrelated file keeps its own content digest.
        var pem = FileContent.ofText("META-INF/ONE.EC", Pkcs7Bundles.pem("CMS", bytes));
        assertEquals(1, digestCount(sf, pem));
        assertEquals(1, digestCount(sf, FileContent.ofBytes("META-INF/ONE.p7s", bytes)));
    }

    private static int digestCount(FileContent... files) throws Exception {
        // Use the production detector and post-processor order.
        var nodes = new ArrayList<INode>();
        var analyzer =
                FileDetectors.forImage(
                        new FileScanOptions(), new ScanCoverage(Target.IMAGE), nodes::addAll);
        for (var file : files) {
            analyzer.analyze(file);
        }
        analyzer.finish();

        // Inspect the signature before the writer merges any components.
        var signers =
                nodes.stream()
                        .filter(SignatureMaterial.class::isInstance)
                        .map(SignatureMaterial.class::cast)
                        .toList();
        assertEquals(1, signers.size());
        return signers.getFirst().getDigests().size();
    }
}
