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

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.fixture.OpenPgpSignatures.*;
import static org.pqca.scan.file.detect.DetectorTestSupport.*;

import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.material.SignatureMaterial;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;
import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.BCPGOutputStream;
import org.bouncycastle.bcpg.CompressionAlgorithmTags;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PacketTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.SignaturePacket;
import org.bouncycastle.bcpg.SignatureSubpacket;
import org.bouncycastle.bcpg.sig.IssuerFingerprint;
import org.bouncycastle.bcpg.sig.IssuerKeyID;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPKeyGenerator;
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyPairGeneratorProvider;
import org.bouncycastle.util.Arrays;
import org.junit.jupiter.api.Test;
import org.pqca.CliLogger;
import org.pqca.scan.file.detect.FileContent;

class OpenPgpSignatureDetectorTest {
    @Test
    void onlyClaimsTheSignatureLinesInClearSignedText() throws Exception {
        // A malformed block and the signed document stay available to other detectors.
        var key = legacyKey().getPGPSecretKeyRing().getSecretKey();
        String text =
                "-----BEGIN PGP SIGNATURE-----\n\nbad\n-----END PGP SIGNATURE-----\n"
                        + new String(clearSigned(key), StandardCharsets.UTF_8)
                        + "trailing\n";
        var findings = detect(new OpenPgpDetector(), FileContent.ofText("message", text));
        int first = text.lines().toList().lastIndexOf("-----BEGIN PGP SIGNATURE-----") + 1;
        int last = text.lines().toList().lastIndexOf("-----END PGP SIGNATURE-----") + 1;

        // Each component points to the start of the readable block.
        assertEquals(2, findings.nodes().size());
        var signed = onlySignature(findings);
        assertEquals(first, signed.getDetectionContext().lineNumber());
        assertEquals(first, signed.getDigests().getFirst().getDetectionContext().lineNumber());
        for (int line = 1; line <= last + 1; line++) {
            assertEquals(line >= first && line <= last, findings.claimed(line), "line " + line);
        }
    }

    @Test
    void aHeaderOrIncompleteSignatureCannotClaimAnInput() throws Exception {
        // The last sample has a complete v4 header, but neither signature integer.
        var key = legacyKey().getPGPSecretKeyRing().getSecretKey();
        var signer = signer(key, PGPSignature.BINARY_DOCUMENT, HashAlgorithmTags.SHA256);
        var header = signer.generateOnePassVersion(false).getEncoded();
        for (byte[] bytes :
                List.of(
                        header,
                        Arrays.concatenate(header, literal(new byte[8])),
                        new byte[] {(byte) 0xc2, 10, 4, 0, 22, 8, 0, 0, 0, 0, 0, 0})) {
            var findings = detect(new OpenPgpDetector(), FileContent.ofBytes("message.pgp", bytes));
            assertTrue(findings.nodes().isEmpty());
            assertFalse(findings.claimed(1));
        }
    }

    @Test
    void missingConflictingAndAmbiguousIssuersLeaveNoSignerLink() throws Exception {
        // Alter just the unhashed issuer declarations of a v4 signature.
        var ring = legacyKey();
        var key = ring.getPGPSecretKeyRing().getSecretKey();
        var input = new ByteArrayInputStream(detached(key).getEncoded());
        var packet = (SignaturePacket) BCPGInputStream.wrap(input).readPacket();
        var id = new IssuerKeyID(false, key.getKeyID());
        var fingerprint = key.getPublicKey().getFingerprint();
        fingerprint[0] ^= 1; // Same key ID, different fingerprint.
        var mismatch = new IssuerFingerprint(false, 4, fingerprint);
        var otherId = new IssuerKeyID(false, key.getKeyID() + 1);
        String keys = ring.toCertificate().toAsciiArmoredString();

        // A fingerprint cannot fall back to a key ID. Two matching key components are ambiguous.
        for (var issuers :
                List.of(
                        new SignatureSubpacket[0],
                        new SignatureSubpacket[] {id, mismatch},
                        new SignatureSubpacket[] {otherId, id})) {
            var altered = SignaturePacket.copyOfWith(packet, issuers);
            assertTrue(scanSignature(keys, altered.getEncoded()).getSigners().isEmpty());
        }
        var ambiguous = scanSignature(keys + keys, packet.getEncoded());
        assertTrue(ambiguous.getSigners().isEmpty());
        assertFalse(ambiguous.getProperties().isEmpty());
    }

    @Test
    void signingKeyCanBeInASecretRingBeforeOrAfterTheSignature() throws Exception {
        // A single signing key supplies its modulus size without exporting the secret key bytes.
        var ring =
                new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_4)
                        .withPrimaryKey(g -> g.generateRsaKeyPair(2048))
                        .build();
        String keys = ring.toAsciiArmoredString();
        byte[] binary = detached(ring.getPGPSecretKeyRing().getSecretKey()).getEncoded();
        String signature = new String(armor(binary), StandardCharsets.US_ASCII);
        for (String text : List.of(keys + signature, signature + keys)) {
            var signed = onlySignature(scan(FileContent.ofText("mixed.asc", text)));
            assertEquals(1, signed.getSigners().size());
            assertInstanceOf(PrivateKey.class, signed.getSigners().getFirst());
            assertEquals(
                    "RSA-PKCS1-1.5-SHA-256-2048", signed.getAlgorithm().orElseThrow().asString());
        }
    }

    @Test
    void mapsCompositeAndHashBasedDocumentSignatures() throws Exception {
        // Generate v6 packets with native signature encodings and different body length formats.
        var keys = new BcPGPKeyPairGeneratorProvider().get(PublicKeyPacket.VERSION_6, new Date());
        var pairs =
                List.of(
                        keys.generateMLDSA65Ed25519KeyPair(),
                        keys.generateSLHDSAShake128fKeyPair());
        var packets = new ByteArrayOutputStream();
        for (var pair : pairs) {
            var pub = pair.getPublicKey();
            var signer =
                    new PGPSignatureGenerator(
                            new BcPGPContentSignerBuilder(
                                    pub.getAlgorithm(), HashAlgorithmTags.SHA512),
                            pub);
            signer.init(PGPSignature.BINARY_DOCUMENT, pair.getPrivateKey());
            signer.update(CONTENT.getBytes(StandardCharsets.UTF_8));
            signer.generate().encode(packets);
        }

        // Each signature keeps the full scheme declared by its packet tag.
        var file = FileContent.ofBytes("signatures.pgp", packets.toByteArray());
        var names =
                detect(new OpenPgpDetector(), file).nodes().stream()
                        .filter(SignatureMaterial.class::isInstance)
                        .map(SignatureMaterial.class::cast)
                        .map(signature -> signature.getAlgorithm().orElseThrow().asString())
                        .toList();
        assertEquals(List.of("ML-DSA-65+Ed25519", "SLH-DSA-SHAKE-128f"), names);
    }

    @Test
    void countsMalformedPacketsAcrossBlocksAndWarnsOnce() throws Exception {
        // Consume all but the last packet with damaged entries, then present three good blocks.
        var key = legacyKey().getPGPSecretKeyRing().getSecretKey();
        var packets = new ByteArrayOutputStream();
        for (int i = 0; i < 255; i++) {
            packets.write(new byte[] {(byte) 0xc2, 1, 42});
        }
        String bad = new String(armor(packets.toByteArray()), StandardCharsets.US_ASCII);
        String good = new String(armor(detached(key).getEncoded()), StandardCharsets.US_ASCII);
        var file = FileContent.ofText("many.asc", bad + good.repeat(3));
        var warnings = new StringWriter();
        var findings =
                CliLogger.LOG.withWriter(
                        new PrintWriter(warnings), () -> detect(new OpenPgpDetector(), file));

        // The first complete signature still fits at the boundary.
        assertEquals(2, findings.nodes().size());
        assertTrue(findings.claimed((int) bad.lines().count() + 1));
        assertFalse(findings.claimed((int) (bad + good).lines().count() + 1));
        assertEquals(1, warnings.toString().lines().count());
        assertTrue(warnings.toString().contains("256"));
    }

    @Test
    void skipsOversizedBodiesAndKeepsSignaturesBeforeBrokenFraming() throws Exception {
        // A definite packet length allows recovery even when the body exceeds the limit.
        byte[] good = detached(legacyKey().getPGPSecretKeyRing().getSecretKey()).getEncoded();
        var bytes = new ByteArrayOutputStream();
        byte[] body = new byte[256 * 1024 + 1];
        try (var out = new BCPGOutputStream(bytes, PacketTags.SIGNATURE, body.length, false)) {
            out.write(body);
        }
        bytes.write(good);
        bytes.write(new byte[] {(byte) 0xc2, (byte) 255, -1, -1, -1, -1});
        var file = FileContent.ofBytes("oversized.sig", bytes.toByteArray());
        assertEquals(1, onlySignature(detect(new OpenPgpDetector(), file)).getDigests().size());
    }

    @Test
    void boundsCompressedInputAcrossBlocksAndStopsAtOneLayer() throws Exception {
        // Nested streams and signatures beyond the shared decompression limit stay unread.
        var good = detached(legacyKey().getPGPSecretKeyRing().getSecretKey()).getEncoded();
        int zip = CompressionAlgorithmTags.ZIP;
        var nested = compress(compress(good, zip), zip);
        assertFalse(
                detect(new OpenPgpDetector(), FileContent.ofBytes("nested.pgp", nested))
                        .claimed(1));
        var large = literal(new byte[2 * 1024 * 1024]);
        var first = armor(compress(Arrays.concatenate(good, large), zip));
        var second = armor(compress(Arrays.concatenate(large, good), zip));
        var file = FileContent.ofBytes("large.asc", Arrays.concatenate(first, second, armor(good)));

        // Preserve the first signature and continue with the next uncompressed armor block.
        var log = new StringWriter();
        var findings =
                CliLogger.LOG.withWriter(
                        new PrintWriter(log), () -> detect(new OpenPgpDetector(), file));
        assertEquals(4, findings.nodes().size());
        assertFalse(
                findings.claimed(
                        (int) new String(first, StandardCharsets.US_ASCII).lines().count() + 1));
        assertEquals(1, log.toString().lines().count());
        assertTrue(log.toString().contains("4194304"));
    }

    private static SignatureMaterial scanSignature(String keys, byte[] signature) throws Exception {
        var text = keys + new String(armor(signature), StandardCharsets.US_ASCII);
        return onlySignature(scan(FileContent.ofText("keys.asc", text)));
    }

    private static SignatureMaterial onlySignature(Findings findings) {
        var signatures =
                findings.nodes().stream()
                        .filter(SignatureMaterial.class::isInstance)
                        .map(SignatureMaterial.class::cast)
                        .toList();
        assertEquals(1, signatures.size());
        return signatures.getFirst();
    }
}
