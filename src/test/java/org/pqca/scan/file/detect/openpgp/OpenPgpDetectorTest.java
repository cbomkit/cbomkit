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
import static org.pqca.scan.file.detect.DetectorTestSupport.*;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.util.Date;
import java.util.List;
import javax.crypto.spec.DHParameterSpec;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.crypto.agreement.DHStandardGroups;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPKeyGenerator;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair;
import org.bouncycastle.util.Arrays;
import org.junit.jupiter.api.Test;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FileContext;

class OpenPgpDetectorTest {
    @Test
    void openPgpPublicRingsPreserveEcRolesAndLegacyCurve25519Encodings() throws Exception {
        // Generate a ring with distinct signing and encryption roles.
        var generator = new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_4);
        var ec =
                generator
                        .withPrimaryKey(PGPKeyPairGenerator::generateNistP256ECDSAKeyPair)
                        .addEncryptionSubkey(PGPKeyPairGenerator::generateNistP256ECDHKeyPair)
                        .addEncryptionSubkey(PGPKeyPairGenerator::generateNistP384ECDHKeyPair)
                        .build()
                        .toCertificate();

        // Include a second ring using the legacy Curve25519 encodings.
        var legacy =
                generator
                        .withPrimaryKey(PGPKeyPairGenerator::generateLegacyEd25519KeyPair)
                        .addEncryptionSubkey(PGPKeyPairGenerator::generateLegacyX25519KeyPair)
                        .build()
                        .toCertificate();

        // Check both rings in a single packet stream.
        byte[] rings = Arrays.concatenate(ec.getEncoded(), legacy.getEncoded());
        Findings findings = detect(new OpenPgpDetector(), FileContent.ofBytes("keyring", rings));
        assertTrue(findings.claimed(1));
        assertEquals(5, findings.nodes().size());
        assertPgpPublicKey(findings.nodes().get(0), "ECDSA-secp256r1", 256);
        assertPgpPublicKey(findings.nodes().get(1), "ECDH-secp256r1", 256);
        assertPgpPublicKey(findings.nodes().get(2), "ECDH-secp384r1", 384);
        assertPgpPublicKey(findings.nodes().get(3), "Ed25519", 256);
        assertPgpPublicKey(findings.nodes().get(4), "x25519", 256);
    }

    @Test
    void openPgpDsaAndElGamalKeysReportTheirModulusSizes() throws Exception {
        // Choose different modulus sizes to distinguish the primary key from the subkey.
        var provider = new BouncyCastleProvider();
        var dsa = KeyPairGenerator.getInstance("DSA", provider);
        dsa.initialize(1024);
        var elGamal = KeyPairGenerator.getInstance("ElGamal", provider);
        var group = DHStandardGroups.rfc7919_ffdhe2048;
        elGamal.initialize(new DHParameterSpec(group.getP(), group.getG()));

        // Combine the DSA and ElGamal public packets in one ring.
        var primary =
                new JcaPGPKeyPair(
                        PublicKeyPacket.VERSION_4,
                        PublicKeyAlgorithmTags.DSA,
                        dsa.generateKeyPair(),
                        new Date());
        var subkey =
                new JcaPGPKeyPair(
                                PublicKeyPacket.VERSION_4,
                                PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT,
                                elGamal.generateKeyPair(),
                                new Date())
                        .asSubkey(new BcKeyFingerprintCalculator());

        // Verify the role and size of each decoded key.
        var ring = new PGPPublicKeyRing(List.of(primary.getPublicKey(), subkey.getPublicKey()));
        Findings findings =
                detect(
                        new OpenPgpDetector(),
                        FileContent.ofBytes("pubring.gpg", ring.getEncoded()));
        assertEquals(2, findings.nodes().size());
        assertPgpPublicKey(findings.nodes().getFirst(), "DSA", 1024);

        var algorithm = assertPgpPublicKey(findings.nodes().getLast(), "ElGamal", 2048);
        assertEquals(PublicKeyEncryption.class, algorithm.getKind());
        assertEquals(
                OIWObjectIdentifiers.elGamalAlgorithm.getId(),
                algorithm.hasChildOfType(Oid.class).orElseThrow().asString());
    }

    private static INode assertPgpPublicKey(INode node, String name, int bits) {
        PublicKey key = assertInstanceOf(PublicKey.class, node);
        assertEquals(Integer.toString(bits), key.getChildren().get(KeyLength.class).asString());

        var algorithm =
                key.getChildren().values().stream()
                        .filter(Algorithm.class::isInstance)
                        .findFirst()
                        .orElseThrow();
        assertEquals(name, algorithm.asString());
        assertNull(key.getDetectionContext().lineNumber());

        return algorithm;
    }

    @Test
    void aTruncatedSecondRingLeavesTheWholeStreamUnclaimed() throws Exception {
        // A complete ring and a truncated one share a single binary input.
        var key =
                new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_6)
                        .withPrimaryKey(PGPKeyPairGenerator::generateEd25519KeyPair)
                        .build();
        byte[] ring = key.toCertificate().getEncoded();
        byte[] stream = Arrays.concatenate(ring, Arrays.copyOf(ring, 12));

        // The first ring must not publish keys or prevent later detectors from running.
        var findings = detect(new OpenPgpDetector(), FileContent.ofBytes("rings.gpg", stream));
        assertTrue(findings.nodes().isEmpty());
        assertFalse(findings.claimed(1));
    }

    @Test
    void onlyDecodedOpenPgpBlocksClaimTheirLines() throws Exception {
        // A truncated binary packet should leave the file unclaimed.
        var key =
                new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_6)
                        .withPrimaryKey(PGPKeyPairGenerator::generateEd25519KeyPair)
                        .build();
        byte[] truncated = Arrays.copyOf(key.getEncoded(), 12);
        assertFalse(
                detect(new OpenPgpDetector(), FileContent.ofBytes("bad.gpg", truncated))
                        .claimed(1));

        // Put the truncated packet in armor before a complete key.
        var bytes = new ByteArrayOutputStream();
        try (var armor = ArmoredOutputStream.builder().build(bytes)) {
            armor.write(truncated);
        }
        String broken = bytes.toString(StandardCharsets.US_ASCII);
        String block = key.toAsciiArmoredString();

        // The UTF-8 prefix looks like a packet header. A failed binary decode must try armor.
        String prefix = "é\n" + broken;
        FileContent file = FileContent.ofText("keys.asc", prefix + block + "after\n");
        var detector = new OpenPgpDetector();
        FileContext context = new FileContext(file);
        assertTrue(detector.supports(file));
        detector.detect(file, context);
        Findings findings = new Findings(context.evaluate(), context);
        assertEquals(1, findings.nodes().size());
        var secret = assertInstanceOf(PrivateKey.class, findings.nodes().getFirst());
        assertTrue(secret.getSecuredBy().isEmpty());

        // Check line ownership on both sides of the boundary between the blocks.
        int first = (int) prefix.lines().count() + 1;
        int last = (int) (prefix + block).lines().count();
        assertFalse(findings.claimed(1));
        assertFalse(findings.claimed(2));
        assertEquals(first, secret.getDetectionContext().lineNumber());
        assertTrue(findings.claimed(first));
        assertTrue(findings.claimed(last));
        assertFalse(findings.claimed(last + 1));

        // In the complete scan the broken block is still reportable as a credential.
        Findings scan = scan(file);
        assertEquals(2, scan.nodes().size());
        assertInstanceOf(PrivateKey.class, scan.nodes().getFirst());
        assertInstanceOf(Credential.class, scan.nodes().getLast());
        assertFalse(scan.claimed(1));
        assertTrue(scan.claimed(2));
    }
}
