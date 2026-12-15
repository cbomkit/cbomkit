package org.pqca.detect.keys;

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;

import org.pqca.detect.Findings;
import org.pqca.files.FileContent;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

class KeyMaterialDetectorTest {
    private static final byte[] EC_PUBLIC_KEY = ecPublicKey();

    private static byte[] ecPublicKey() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            return generator.generateKeyPair().getPublic().getEncoded();
        } catch (Exception error) {
            throw new AssertionError(error);
        }
    }

    private static String pem(String label, byte[] der) {
        return "-----BEGIN " + label + "-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der)
                + "\n-----END " + label + "-----\n";
    }

    private static Findings detect(FileContent file) {
        Findings findings = new Findings();
        new KeyMaterialDetector().detect(file, findings);
        return findings;
    }

    @Test
    void pemBlocksAreLocatedAtTheirHeaderAndClaimTheirLines() {
        String text = "intro\n\n" + pem("PUBLIC KEY", EC_PUBLIC_KEY) + "after\n";
        Findings findings = detect(FileContent.ofText("keys/a.pem", text));
        PublicKey key = (PublicKey) findings.nodes().getFirst();
        assertEquals(3, key.getDetectionContext().lineNumber());
        assertEquals("DER", key.getKeyFormat().orElseThrow());
        assertArrayEquals(EC_PUBLIC_KEY, key.getPublicKeyContent().orElseThrow());
        int last = text.lines().toList().indexOf("-----END PUBLIC KEY-----") + 1;
        assertFalse(findings.claimed(2));
        assertTrue(findings.claimed(3));
        assertTrue(findings.claimed(last));
        assertFalse(findings.claimed(last + 1));
    }

    @Test
    void wholeFileDerHasPathOnlyEvidenceAndTheSameValueAsPem() {
        Findings der = detect(FileContent.ofBytes("keys/a.der", EC_PUBLIC_KEY));
        PublicKey key = (PublicKey) der.nodes().getFirst();
        assertNull(key.getDetectionContext().lineNumber());
        assertArrayEquals(EC_PUBLIC_KEY, key.getPublicKeyContent().orElseThrow());
        assertTrue(der.claimed(1));
    }

    @Test
    void truncatedAndUnterminatedBlocksAreSkipped() {
        String broken = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
        String open = "-----BEGIN PUBLIC KEY-----\n" + Base64.getEncoder().encodeToString(EC_PUBLIC_KEY);
        assertEquals(List.of(), detect(FileContent.ofText("a.pem", broken)).nodes());
        assertEquals(List.of(), detect(FileContent.ofText("b.pem", open)).nodes());
        assertFalse(detect(FileContent.ofText("a.pem", broken)).claimed(1));
    }

    @Test
    void aNewHeaderRecoversFromAnUnterminatedBlock() {
        String text = "-----BEGIN PUBLIC KEY-----\nAAAA\n" + pem("PUBLIC KEY", EC_PUBLIC_KEY);
        List<INode> nodes = detect(FileContent.ofText("a.pem", text)).nodes();
        assertEquals(1, nodes.size());
        assertEquals(3, ((PublicKey) nodes.getFirst()).getDetectionContext().lineNumber());
    }

    @Test
    void encryptedKeysKeepTheirFormatAndProtectionWithoutAnAlgorithm() throws Exception {
        byte[] encrypted = resource("encrypted-key.der");
        PrivateKey pem =
                (PrivateKey)
                        detect(FileContent.ofText("k.pem", pem("ENCRYPTED PRIVATE KEY", encrypted)))
                                .nodes()
                                .getFirst();
        PrivateKey der = (PrivateKey) detect(FileContent.ofBytes("k.der", encrypted)).nodes().getFirst();
        assertEquals("PEM", pem.getKeyFormat().orElseThrow());
        assertEquals("DER", der.getKeyFormat().orElseThrow());
        for (PrivateKey key : List.of(pem, der)) {
            // The envelope's scheme protects the key and is never taken as its algorithm.
            assertTrue(key.getChildren().values().stream().noneMatch(Algorithm.class::isInstance));
            assertEquals(
                    "PBES2-AES-256-CBC",
                    key.getSecuredBy().orElseThrow().getAlgorithm().orElseThrow().asString());
        }
    }

    @Test
    void sshPublicKeyLinesAreKeys() {
        String line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea user@host";
        Findings findings = detect(FileContent.ofText("id_ed25519.pub", "# comment\n" + line + "\n"));
        PublicKey key = (PublicKey) findings.nodes().getFirst();
        assertEquals(2, key.getDetectionContext().lineNumber());
        assertEquals("Ed25519", key.getName());
        assertTrue(findings.claimed(2));
    }

    @Test
    void unrelatedDerIsIgnored() {
        // DigestInfo pairs an identifier with an octet string, like an encrypted key.
        byte[] digestInfo = Base64.getDecoder().decode("MCEwCQYFKw4DAhoFAAQUEfatjsUqKYSrqv18O1FlA3hcIHI=");
        assertEquals(List.of(), detect(FileContent.ofBytes("sig.bin", digestInfo)).nodes());
        assertFalse(detect(FileContent.ofBytes("sig.bin", digestInfo)).claimed(1));
        assertEquals(List.of(), detect(FileContent.ofBytes("x", new byte[] {0x30, 0x00})).nodes());
    }

    @Test
    void certificatesAreMappedWithBothRelationships() throws Exception {
        String text = new String(resource("ec-certificate.pem"), StandardCharsets.US_ASCII);
        Certificate certificate =
                (Certificate) detect(FileContent.ofText("c.pem", text)).nodes().getFirst();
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

    @Test
    void pemAndDerCopiesOfACertificateShareItsFingerprint() throws Exception {
        String text = new String(resource("ec-certificate.pem"), StandardCharsets.US_ASCII);
        Certificate pem = (Certificate) detect(FileContent.ofText("a.pem", text)).nodes().getFirst();
        byte[] der = Base64.getMimeDecoder().decode(text.replaceAll("-----[A-Z ]+-----", ""));
        Certificate binary =
                (Certificate) detect(FileContent.ofBytes("b.der", der)).nodes().getFirst();

        String fingerprint =
                HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(der));
        assertEquals(fingerprint, pem.getIdentity().orElseThrow());
        assertEquals(fingerprint, binary.getIdentity().orElseThrow());
        assertEquals("DER", binary.getCertificateFormat().orElseThrow());
    }

    private static byte[] resource(String name) throws Exception {
        try (var input = KeyMaterialDetectorTest.class.getResourceAsStream("/fixtures/" + name)) {
            assertNotNull(input, "Missing test fixture: " + name);
            return input.readAllBytes();
        }
    }
}
