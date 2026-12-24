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
package org.pqca.scan.file.detect;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.fixture.Pkcs7Bundles.pem;
import static org.pqca.scan.file.detect.DetectorTestSupport.*;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPKeyGenerator;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.CmsSignatures;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.detect.der.DerDetector;
import org.pqca.scan.file.detect.keystore.KeyStoreDetector;
import org.pqca.scan.file.detect.openpgp.OpenPgpDetector;
import org.pqca.scan.file.detect.pem.PemDetector;

class MixedFormatsTest {
    @Test
    void detectorsUseContentEvenWhenFileNamesAreMisleading() throws Exception {
        // The store detector must leave a binary public key available for DER.
        var der = FileContent.ofBytes("store.jks", EC_PUBLIC_KEY);
        var store = detect(new KeyStoreDetector(), der);
        assertFalse(store.claimed(1));
        assertTrue(store.nodes().isEmpty());
        assertTrue(detect(new DerDetector(), der).claimed(1));

        // OpenPGP armor has its own detector even though it shares the BEGIN prefix with PEM.
        var key =
                new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_6)
                        .withPrimaryKey(PGPKeyPairGenerator::generateEd25519KeyPair)
                        .build();
        var pgp = FileContent.ofText("key.pem", key.toCertificate().toAsciiArmoredString());
        assertFalse(detect(new PemDetector(), pgp).claimed(1));
        assertTrue(detect(new OpenPgpDetector(), pgp).claimed(1));

        // A header without a key must leave the file available to later detectors.
        var incomplete = FileContent.ofText("key.pem", "-----BEGIN PGP PUBLIC KEY BLOCK-----\n");
        assertFalse(scan(incomplete).claimed(1));
    }

    @Test
    void mixedKeyFormatsKeepTheirSourceLocations() throws Exception {
        // Place an SSH key between two copies of the same PEM key.
        String pem = pem("PUBLIC KEY", EC_PUBLIC_KEY);
        var ssh = OpenSshKeys.ed25519().getPublic();
        String blob = Base64.getEncoder().encodeToString(OpenSshKeys.publicBlob(ssh));
        String text = pem + "ssh-ed25519 " + blob + "\n" + pem;
        Findings findings = scan(FileContent.ofText("keys", text));

        // Check each occurrence by key content, independent of detector order.
        int sshLine = (int) pem.lines().count() + 1;
        assertEquals(3, findings.nodes().size());
        assertEquals(List.of(1, sshLine + 1), findings.linesForPublicKey(EC_PUBLIC_KEY));
        assertEquals(List.of(sshLine), findings.linesForPublicKey(ssh.getEncoded()));
        assertTrue(findings.claimed(sshLine));
        assertTrue(findings.claimed(sshLine + 1));
    }

    @Test
    void encryptedKeysKeepTheirFormatAndProtectionWithoutAnAlgorithm() throws Exception {
        // Read the same encrypted envelope in both supported encodings.
        byte[] encrypted = resource("encrypted-key.der");
        PrivateKey pem =
                (PrivateKey)
                        scan(FileContent.ofText("k.pem", pem("ENCRYPTED PRIVATE KEY", encrypted)))
                                .nodes()
                                .getFirst();
        PrivateKey der =
                (PrivateKey) scan(FileContent.ofBytes("k.der", encrypted)).nodes().getFirst();

        assertEquals("PEM", pem.getKeyFormat().orElseThrow());
        assertEquals("DER", der.getKeyFormat().orElseThrow());

        for (PrivateKey key : List.of(pem, der)) {
            // The envelope's scheme protects the key and is never taken as its algorithm.
            assertTrue(key.getChildren().values().stream().noneMatch(Algorithm.class::isInstance));
            var scheme = key.getSecuredBy().orElseThrow().getAlgorithm().orElseThrow();
            assertEquals("PBES2-AES-256-CBC", scheme.asString());
            assertEquals(
                    PKCSObjectIdentifiers.id_PBES2.getId(),
                    scheme.getChildren().get(Oid.class).asString());
        }
    }

    @Test
    void aRequestLabelAloneCannotTurnOtherDerObjectsIntoRequests() throws Exception {
        // Give a certificate a request label without changing the encoded object.
        byte[] issued = Pkcs7Bundles.certificate("issued").getEncoded();
        String text =
                pem("CERTIFICATE REQUEST", issued) + pem("NEW CERTIFICATE REQUEST", EC_PUBLIC_KEY);

        Findings invalid = scan(FileContent.ofText("invalid.csr", text));
        assertTrue(invalid.nodes().isEmpty());
        assertFalse(invalid.claimed(1));

        // The original binary object should still decode as a certificate.
        Findings certificate = scan(FileContent.ofBytes("issued.csr", issued));
        assertInstanceOf(Certificate.class, certificate.nodes().getFirst());
    }

    @Test
    void pkcs7BundlesReportEachCertificateAtTheBundle() throws Exception {
        // Encode multiple certificates in a single bundle for both source formats.
        List<org.bouncycastle.asn1.x509.Certificate> chain =
                List.of(
                        Pkcs7Bundles.certificate("ca").toASN1Structure(),
                        Pkcs7Bundles.certificate("leaf").toASN1Structure());
        byte[] der = Pkcs7Bundles.der(chain);

        // A binary bundle has path-only evidence for every certificate, and claims the file.
        Findings binary = scan(FileContent.ofBytes("certs/chain.p7b", der));
        assertEquals(2, binary.nodes().size());
        for (INode node : binary.nodes()) {
            Certificate certificate = (Certificate) node;
            assertNull(certificate.getDetectionContext().lineNumber());
            assertEquals("DER", certificate.getCertificateFormat().orElseThrow());
            assertTrue(certificate.getSubjectPublicKey().isPresent());
            assertTrue(certificate.getSignatureAlgorithm().isPresent());
        }
        assertTrue(binary.claimed(1));

        // A PEM bundle is located at its opening line and claims every line of the block.
        String text = "# chain\n" + Pkcs7Bundles.pem("PKCS7", der) + "after\n";
        Findings pem = scan(FileContent.ofText("certs/chain.p7b", text));
        assertEquals(2, pem.nodes().size());

        int last = text.lines().toList().indexOf("-----END PKCS7-----") + 1;
        for (INode node : pem.nodes()) {
            assertEquals(2, ((Certificate) node).getDetectionContext().lineNumber());
            assertEquals("PEM", ((Certificate) node).getCertificateFormat().orElseThrow());
        }
        assertFalse(pem.claimed(1));
        assertTrue(pem.claimed(last));
        assertFalse(pem.claimed(last + 1));

        // Both encodings identify the same certificates.
        assertEquals(identities(binary), identities(pem));
    }

    @Test
    void aMappingFailureLeavesTheEntireBundleUnclaimed() throws Exception {
        // Give the second v3 certificate a subject with a common name OID but no value.
        var first = Pkcs7Bundles.certificate("a").toASN1Structure();
        var second = Pkcs7Bundles.certificate("second certificate").toASN1Structure();
        var signed = ASN1Sequence.getInstance(second).toArray();
        var tbs = ASN1Sequence.getInstance(signed[0]).toArray();
        tbs[5] = new DERSequence(new DERSet(new DERSequence(BCStyle.CN)));
        signed[0] = new DERSequence(tbs);
        byte[] bundle = Pkcs7Bundles.der(List.of(first, new DERSequence(signed)));

        // Both entries must survive parsing so the failure occurs during mapping.
        var holders = List.copyOf(new CMSSignedData(bundle).getCertificates().getMatches(null));
        assertEquals(2, holders.size());
        assertEquals(first, holders.getFirst().toASN1Structure());
        byte[] subject = holders.getLast().getSubject().getEncoded();
        assertThrows(IllegalArgumentException.class, () -> new X500Principal(subject));

        // Neither parser should publish the first certificate or cover the failed bundle.
        var der = detect(new DerDetector(), FileContent.ofBytes("chain.p7b", bundle));
        assertTrue(der.nodes().isEmpty());
        assertFalse(der.claimed(1));

        // A later PEM block remains available at its original line.
        String block = pem("PKCS7", bundle);
        var file = FileContent.ofText("chain.pem", block + pem("PUBLIC KEY", EC_PUBLIC_KEY));
        var pem = detect(new PemDetector(), file);
        assertEquals(1, pem.nodes().size());
        assertFalse(pem.claimed(1));
        assertEquals(
                List.of((int) block.lines().count() + 1), pem.linesForPublicKey(EC_PUBLIC_KEY));

        // A readable signer is independent of the damaged certificate.
        var signer = CmsSignatures.signer("external", "secp256r1", "SHA256withECDSA", false);
        var signedData = CmsSignatures.sign(false, holders, signer);
        var bytes = CmsSignatures.encode(signedData, ASN1Encoding.DER);
        var signedBundle = scan(FileContent.ofBytes("signed.p7s", bytes));
        assertTrue(signedBundle.claimed(1));
        assertEquals(
                List.of(Certificate.class, DigestMaterial.class, SignatureMaterial.class),
                signedBundle.nodes().stream().map(Object::getClass).toList());
    }

    @Test
    void pemAndDerCopiesOfACertificateShareItsFingerprint() throws Exception {
        // Read one certificate from both its PEM and DER representations.
        String text = new String(resource("ec-certificate.pem"), StandardCharsets.US_ASCII);
        Certificate pem = (Certificate) scan(FileContent.ofText("a.pem", text)).nodes().getFirst();

        byte[] der = Base64.getMimeDecoder().decode(text.replaceAll("-----[A-Z ]+-----", ""));
        Certificate binary =
                (Certificate) scan(FileContent.ofBytes("b.der", der)).nodes().getFirst();

        // Compare both identities with the digest of the original DER bytes.
        String fingerprint =
                HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(der));
        assertEquals(fingerprint, pem.getIdentity().orElseThrow());
        assertEquals(fingerprint, binary.getIdentity().orElseThrow());
        assertEquals("DER", binary.getCertificateFormat().orElseThrow());
    }

    @Test
    void pkcs7BundlesYieldEveryCertificateInTheirSet() throws Exception {
        // Build a single certificate set to compare across container encodings.
        List<X509CertificateHolder> chain =
                List.of(
                        Pkcs7Bundles.certificate("one"),
                        Pkcs7Bundles.certificate("two"),
                        Pkcs7Bundles.certificate("three"));
        var asn1 = chain.stream().map(X509CertificateHolder::toASN1Structure).toList();
        byte[] der = Pkcs7Bundles.der(asn1);

        // Check the whole set after decoding each binary and armored form.
        Map<String, FileContent> forms =
                Map.of(
                        "DER", FileContent.ofBytes("certs", der),
                        "BER", FileContent.ofBytes("certs", Pkcs7Bundles.ber(asn1)),
                        "PKCS7", FileContent.ofText("certs", pem("PKCS7", der)),
                        "CMS", FileContent.ofText("certs", pem("CMS", der)),
                        "CERTIFICATE", FileContent.ofText("certs", pem("CERTIFICATE", der)));
        forms.forEach((form, file) -> {
            var nodes = scan(file).nodes();
            var subjects =
                    nodes.stream()
                            .map(node -> ((Certificate) node).getSubjectName().orElseThrow())
                            .sorted()
                            .toList();
            assertEquals(List.of("CN=one", "CN=three", "CN=two"), subjects, form);
            String format = form.equals("DER") || form.equals("BER") ? "DER" : "PEM";
            nodes.forEach(node ->
                    assertEquals(
                            format,
                            ((Certificate) node).getCertificateFormat().orElseThrow(),
                            form));
        });
    }
}
