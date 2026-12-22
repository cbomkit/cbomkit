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
package org.pqca.scan.file.detect.material;

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import javax.crypto.spec.DHParameterSpec;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERBMPString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.sec.ECPrivateKey;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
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
import org.bouncycastle.pkcs.PKCS12PfxPduBuilder;
import org.bouncycastle.pkcs.PKCS12SafeBag;
import org.bouncycastle.pkcs.PKCS12SafeBagBuilder;
import org.bouncycastle.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.FileDetectors;
import org.pqca.scan.file.FileScanOptions;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FileContext;

class MaterialDetectorTest {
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
        return "-----BEGIN "
                + label
                + "-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(der)
                + "\n-----END "
                + label
                + "-----\n";
    }

    private record Findings(List<INode> nodes, FileContext context) {
        boolean claimed(int line) {
            return context.covered(line);
        }

        List<Integer> linesForPublicKey(byte[] encoded) {
            return nodes.stream()
                    .filter(PublicKey.class::isInstance)
                    .map(PublicKey.class::cast)
                    .filter(key ->
                            Arrays.areEqual(encoded, key.getPublicKeyContent().orElseThrow()))
                    .map(key -> key.getDetectionContext().lineNumber())
                    .sorted()
                    .toList();
        }
    }

    private static Findings detect(FileContent file) {
        // Treat each fixture as a complete scan with default trust settings.
        var nodes = new ArrayList<INode>();
        var analyzer = FileDetectors.create(new FileScanOptions(), null, nodes::addAll);
        FileContext context = assertDoesNotThrow(() -> analyzer.analyze(file));

        // Collect deferred certificates after the file's immediate findings.
        assertDoesNotThrow(analyzer::finish);
        return new Findings(nodes, context);
    }

    @Test
    void formatChecksUseContentEvenWhenFileNamesAreMisleading() {
        // A binary public key is a DER candidate, but it does not have a key store header.
        var der = FileContent.ofBytes("store.jks", EC_PUBLIC_KEY);
        assertTrue(new DerDetector().supports(der));
        assertFalse(new KeyStoreDetector().supports(der));

        // OpenPGP armor has its own detector even though it shares the BEGIN prefix with PEM.
        var pgp = FileContent.ofText("key.pem", "-----BEGIN PGP PUBLIC KEY BLOCK-----\n");
        assertTrue(new OpenPgpDetector().supports(pgp));
        assertFalse(new PemDetector().supports(pgp));
        assertFalse(detect(pgp).claimed(1));
    }

    @Test
    void pemBlocksAreLocatedAtTheirHeaderAndClaimTheirLines() {
        // Surround the PEM block with unrelated text to expose off-by-one errors.
        String text = "intro\n\n" + pem("PUBLIC KEY", EC_PUBLIC_KEY) + "after\n";
        Findings findings = detect(FileContent.ofText("keys/a.pem", text));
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
                detect(FileContent.ofText("config.py", "# keys\n" + line + "\nafter\n"));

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
    void mixedKeyFormatsKeepTheirSourceLocations() throws Exception {
        // Place an SSH key between two copies of the same PEM key.
        String pem = pem("PUBLIC KEY", EC_PUBLIC_KEY);
        var ssh = OpenSshKeys.ed25519().getPublic();
        String blob = Base64.getEncoder().encodeToString(OpenSshKeys.publicBlob(ssh));
        String text = pem + "ssh-ed25519 " + blob + "\n" + pem;
        Findings findings = detect(FileContent.ofText("keys", text));

        // Check each occurrence by key content, independent of detector order.
        int sshLine = (int) pem.lines().count() + 1;
        assertEquals(3, findings.nodes().size());
        assertEquals(List.of(1, sshLine + 1), findings.linesForPublicKey(EC_PUBLIC_KEY));
        assertEquals(List.of(sshLine), findings.linesForPublicKey(ssh.getEncoded()));
        assertTrue(findings.claimed(sshLine));
        assertTrue(findings.claimed(sshLine + 1));
    }

    @Test
    void embeddedKeysShareTheFieldLocationAndInlineKeysKeepTheirOwn() throws Exception {
        // Encode two different key formats in one field.
        String pem = pem("PUBLIC KEY", EC_PUBLIC_KEY);
        var ssh = OpenSshKeys.ed25519().getPublic();
        String blob = Base64.getEncoder().encodeToString(OpenSshKeys.publicBlob(ssh));
        String bundle = pem + "ssh-ed25519 " + blob + "\n";
        String encoded =
                Base64.getEncoder().encodeToString(bundle.getBytes(StandardCharsets.US_ASCII));

        // Repeat the PEM key as plain text in the same manifest.
        String yaml =
                """
                kind: Secret
                data:
                  bundle: %s
                stringData:
                  key: |
                %s
                """
                        .formatted(encoded, pem.indent(4));
        Findings findings = detect(FileContent.ofText("keys.yaml", yaml));

        // Both embedded keys point to the bundle, while the inline copy points to its header.
        assertEquals(3, findings.nodes().size());
        assertEquals(List.of(3, 6), findings.linesForPublicKey(EC_PUBLIC_KEY));
        assertEquals(List.of(3), findings.linesForPublicKey(ssh.getEncoded()));
    }

    @Test
    void embeddedPemCoversOnlyTheOriginalField() {
        // The YAML field starts after the last line number of the decoded PEM block.
        String block = pem("PUBLIC KEY", EC_PUBLIC_KEY);
        String decoded = "before\n" + block + "after\n";
        String encoded =
                Base64.getEncoder().encodeToString(decoded.getBytes(StandardCharsets.UTF_8));
        String yaml =
                "kind: Secret\ndata:\n"
                        + "\n".repeat(10)
                        + "  key: |\n    "
                        + encoded
                        + "\nafter: ok\n";
        var manifest = FileContent.ofText("secret.yaml", yaml);

        // A decoded block produces a finding without reserving any local lines.
        var field = KubernetesData.in(manifest).getFirst();
        var content = manifest.embedded(field.decoded(), field.location());
        var local = new FileContext(content);
        new PemDetector().detect(content, local);
        assertEquals(1, local.evaluate().size());
        assertFalse(local.covered(2));

        // The enclosing document only covers the field and retains its exact column.
        var findings = detect(manifest);
        var key = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
        var location = key.getDetectionContext();
        assertEquals("secret.yaml", location.filePath());
        assertEquals(13, location.lineNumber());
        assertEquals(7, location.offSet());
        assertFalse(findings.claimed(2));
        assertFalse(findings.claimed(12));
        assertTrue(findings.claimed(13));
        assertTrue(findings.claimed(14));
        assertFalse(findings.claimed(15));
    }

    @Test
    void kubernetesDecodesOnlyOneLayerOfMaterial() {
        // A manifest inside a Secret is data and must not trigger another Kubernetes pass.
        String key = Base64.getEncoder().encodeToString(EC_PUBLIC_KEY);
        String nested = "kind: Secret\ndata:\n  key: " + key + "\n";
        String encoded =
                Base64.getEncoder().encodeToString(nested.getBytes(StandardCharsets.UTF_8));
        String manifest = "kind: Secret\ndata:\n  nested: " + encoded + "\n  key: " + key + "\n";

        // The independent key still maps to its own field in the outer document.
        Findings findings = detect(FileContent.ofText("manifest", manifest));
        assertEquals(1, findings.nodes().size());
        var found = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
        assertEquals(4, found.getDetectionContext().lineNumber());
        assertFalse(findings.claimed(3));
        assertTrue(findings.claimed(4));
    }

    @Test
    void kubernetesLeavesCredentialDetectionToTheOuterFile() {
        // Put the same synthetic token inside a decoded value and in the original document.
        String token = "AK" + "IA" + "BCDEFGHIJK7253QZ";
        String encoded =
                Base64.getEncoder().encodeToString(token.getBytes(StandardCharsets.US_ASCII));
        String yaml =
                "kind: Secret\ndata:\n  encoded: " + encoded + "\nstringData:\n  plain: " + token;

        // Only the visible credential belongs to the scan.
        Findings findings = detect(FileContent.ofText("manifest.yaml", yaml));
        assertEquals(1, findings.nodes().size());
        assertInstanceOf(Credential.class, findings.nodes().getFirst());
        assertFalse(findings.claimed(3));
        assertTrue(findings.claimed(5));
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
        Findings findings = detect(FileContent.ofText("keys.json", json));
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
    void kubernetesDecodesOnlyBinaryFieldsAndClaimsOnlyReadableValues() throws Exception {
        // Prepare both a binary certificate and a bundle with multiple objects.
        byte[] der = Pkcs7Bundles.certificate("ca").getEncoded();
        String base64 = Base64.getEncoder().encodeToString(der);
        String bundle = pem("CERTIFICATE", der) + pem("PUBLIC KEY", EC_PUBLIC_KEY);

        // Mix supported fields with values that should remain unclaimed.
        String yaml =
                """
                kind: Secret
                data:
                  incomplete: 'not base64!'
                  plain: YWJj
                  bundle: %s
                stringData:
                  ignored: %s
                ---
                kind: ConfigMap
                data: {ignored: %s}
                binaryData:
                  ca: |
                    %s
                after: ok
                ---
                kind: Other
                data: {ignored: %s}
                ---
                kind: Secret
                data: [malformed
                """
                        .formatted(
                                Base64.getEncoder()
                                        .encodeToString(bundle.getBytes(StandardCharsets.US_ASCII)),
                                base64,
                                base64,
                                base64,
                                base64);

        // Check the decoded objects and their original field locations.
        Findings findings = detect(FileContent.ofText("manifest.yaml", yaml));
        assertEquals(3, findings.nodes().size());
        var key = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
        var ca = assertInstanceOf(Certificate.class, findings.nodes().get(1));
        var copy = assertInstanceOf(Certificate.class, findings.nodes().getLast());
        assertEquals(ca.getIdentity(), copy.getIdentity());
        assertEquals(5, ca.getDetectionContext().lineNumber());
        assertEquals(5, key.getDetectionContext().lineNumber());
        assertEquals(12, copy.getDetectionContext().lineNumber());

        // Only the readable binary fields should reserve lines for this detector.
        for (int line = 1; line <= yaml.lines().count(); line++) {
            assertEquals(
                    line == 5 || line == 12 || line == 13, findings.claimed(line), "line " + line);
        }
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                """
                apiVersion: v1
                kind: List
                items:
                - apiVersion: v1
                  kind: Secret
                  data:
                    tls.crt: %s
                    tls.key: %s
                """,
                """
                apiVersion: v1
                kind: SecretList
                items:
                - data:
                    tls.crt: %s
                    tls.key: %s
                """,
                """
                {"apiVersion": "v1", "kind": "List", "items": [
                  {"apiVersion": "v1", "kind": "Secret", "data": {
                    "tls.crt": "%s",
                    "tls.key": "%s"
                  }}
                ]}
                """,
                """
                {"apiVersion": "v1", "kind": "SecretList", "items": [
                  {"data": {
                    "tls.crt": "%s",
                    "tls.key": "%s"
                  }}
                ]}
                """
            })
    void kubernetesListsReadSecretsWithExplicitOrInheritedKinds(String template) throws Exception {
        // Encode the certificate and key separately so their positions can be checked.
        String cert =
                Base64.getEncoder().encodeToString(Pkcs7Bundles.certificate("tls").getEncoded());
        String key =
                Base64.getEncoder()
                        .encodeToString(
                                KeyPairGenerator.getInstance("EC")
                                        .generateKeyPair()
                                        .getPrivate()
                                        .getEncoded());

        String manifest = template.formatted(cert, key);
        FileContent file = FileContent.ofText("manifest", manifest);
        Findings findings = detect(file);
        assertEquals(2, findings.nodes().size());
        var privateKey = assertInstanceOf(PrivateKey.class, findings.nodes().getFirst());
        var certificate = assertInstanceOf(Certificate.class, findings.nodes().getLast());

        // Compare the evidence with the physical lines of the encoded fields.
        int certLine = file.lineAt(manifest.indexOf(cert));
        int keyLine = file.lineAt(manifest.indexOf(key));
        assertEquals(certLine, certificate.getDetectionContext().lineNumber());
        assertEquals(keyLine, privateKey.getDetectionContext().lineNumber());
        assertTrue(findings.claimed(certLine));
        assertTrue(findings.claimed(keyLine));
    }

    @Test
    void kubernetesListsIgnoreUnrelatedDataAndResolveAliasesOnce() {
        // Reuse the same bytes across supported fields, aliases and unrelated list items.
        String yaml =
                """
                apiVersion: v1
                kind: List
                items:
                - apiVersion: v1
                  kind: Secret
                  data: {first: &key %1$s}
                - kind: Secret
                  data: {ignored: %1$s}
                - apiVersion: example.org/v1
                  kind: Secret
                  data: {ignored: %1$s}
                - apiVersion: v1
                  kind: ConfigMap
                  data: {ignored: %1$s}
                  binaryData: {alias: *key, second: %1$s}
                ---
                apiVersion: v1
                kind: SecretList
                items:
                - kind: Secret
                  stringData: {ignored: %1$s}
                ---
                apiVersion: v1
                kind: ConfigMapList
                items:
                - data: {ignored: %1$s}
                  binaryData: {third: %1$s}
                """
                        .formatted(Base64.getEncoder().encodeToString(EC_PUBLIC_KEY));

        // Only distinct physical values in supported fields should claim lines.
        Findings findings = detect(FileContent.ofText("lists.yaml", yaml));
        assertEquals(3, findings.nodes().size());
        for (int line = 1; line <= yaml.lines().count(); line++) {
            assertEquals(
                    line == 6 || line == 15 || line == 27, findings.claimed(line), "line " + line);
        }
    }

    @Test
    void malformedKubernetesListDoesNotHideTheNextDocument() {
        // Follow a malformed list with a valid document in the same stream.
        String yaml =
                """
                apiVersion: v1
                kind: List
                items:
                - {apiVersion: v1, kind: Secret, data: {key: %1$s}}
                - {apiVersion: v1, kind: Secret, data: [invalid]}
                ---
                apiVersion: v1
                kind: Secret
                data: {key: %1$s}
                """
                        .formatted(Base64.getEncoder().encodeToString(EC_PUBLIC_KEY));

        Findings findings = detect(FileContent.ofText("lists.yaml", yaml));
        assertEquals(1, findings.nodes().size());
        assertFalse(findings.claimed(4));
        assertTrue(findings.claimed(9));
    }

    @Test
    void kubernetesKeepsDistinctLocationsForEqualValuesAndResolvesAliasesOnce() {
        // Use an alias and a separate copy of the same encoded value.
        String encoded = Base64.getEncoder().encodeToString(EC_PUBLIC_KEY);
        String yaml =
                """
                kind: Secret
                data: [invalid]
                ---
                apiVersion: v1
                stringData: {ignored: %1$s}
                data:
                  first: &key %1$s
                  reference: *key
                  second: !!binary |
                    %1$s
                kind: Secret
                ---
                kind: Secret
                data: {broken: !!binary [not, a, scalar]}
                """
                        .formatted(encoded);

        // Expect one location per physical scalar, regardless of how often it is referenced.
        Findings findings = detect(FileContent.ofText("keys.yaml", yaml));
        assertEquals(2, findings.nodes().size());
        var first = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
        var second = assertInstanceOf(PublicKey.class, findings.nodes().getLast());
        assertEquals(7, first.getDetectionContext().lineNumber());
        assertEquals(9, second.getDetectionContext().lineNumber());

        for (int line = 1; line <= yaml.lines().count(); line++) {
            assertEquals(
                    line == 7 || line == 9 || line == 10, findings.claimed(line), "line " + line);
        }
    }

    @Test
    void extensionlessKubeconfigReportsKeysAndCertificatesAtTheirFields() throws Exception {
        // Encode the CA, client certificate and key as kubeconfig data.
        String cert =
                Base64.getEncoder().encodeToString(Pkcs7Bundles.certificate("ca").getEncoded());
        String key =
                Base64.getEncoder()
                        .encodeToString(
                                KeyPairGenerator.getInstance("EC")
                                        .generateKeyPair()
                                        .getPrivate()
                                        .getEncoded());

        String config =
                """
                clusters:
                - cluster:
                    certificate-authority-data: %s
                users:
                - user:
                    client-certificate-data: %s
                    client-key-data: %s
                    token: %s
                """
                        .formatted(cert, cert, key, key);

        // Verify discovery by content and the original kubeconfig field locations.
        Findings findings = detect(FileContent.ofText(".kube/config", config));
        assertEquals(3, findings.nodes().size());
        assertEquals(
                7, ((PrivateKey) findings.nodes().getFirst()).getDetectionContext().lineNumber());
        assertEquals(3, ((Certificate) findings.nodes().get(1)).getDetectionContext().lineNumber());
        assertEquals(
                6, ((Certificate) findings.nodes().getLast()).getDetectionContext().lineNumber());
        assertFalse(findings.claimed(8));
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
        Findings findings = detect(FileContent.ofText("Keys.java", text));
        assertEquals(1, findings.nodes().size());
        assertFalse(findings.claimed(1));
        assertFalse(findings.claimed(2));
        assertFalse(findings.claimed(3));
        assertTrue(findings.claimed(4));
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
    void dsaKeysWithInheritedOrMalformedParametersKeepTheirAlgorithmWithoutASize()
            throws Exception {
        // A DSA certificate may inherit p, q and g. The public value y never gives the key size.
        for (AlgorithmIdentifier id :
                List.of(
                        new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa),
                        new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa, new DERSequence()))) {
            byte[] der = new SubjectPublicKeyInfo(id, new ASN1Integer(17)).getEncoded();
            PublicKey key =
                    (PublicKey) detect(FileContent.ofBytes("dsa.pub", der)).nodes().getFirst();
            assertEquals("DSA", key.getName());
            assertTrue(key.hasChildOfType(KeyLength.class).isEmpty());
        }
    }

    @Test
    void truncatedAndUnterminatedBlocksAreSkipped() {
        String broken = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
        String open =
                "-----BEGIN PUBLIC KEY-----\n" + Base64.getEncoder().encodeToString(EC_PUBLIC_KEY);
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
        // Read the same encrypted envelope in both supported encodings.
        byte[] encrypted = resource("encrypted-key.der");
        PrivateKey pem =
                (PrivateKey)
                        detect(FileContent.ofText("k.pem", pem("ENCRYPTED PRIVATE KEY", encrypted)))
                                .nodes()
                                .getFirst();
        PrivateKey der =
                (PrivateKey) detect(FileContent.ofBytes("k.der", encrypted)).nodes().getFirst();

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
        String line =
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea user@host";
        Findings findings =
                detect(FileContent.ofText("id_ed25519.pub", "# comment\n" + line + "\n"));
        PublicKey key = (PublicKey) findings.nodes().getFirst();
        assertEquals(2, key.getDetectionContext().lineNumber());
        assertEquals("Ed25519", key.getName());
        assertTrue(findings.claimed(2));
    }

    @Test
    void sshCommentsOptionsAndMalformedEntriesCannotSupplyAdditionalKeys() throws Exception {
        // Reuse a real key blob in valid entries and misleading text.
        var generator = KeyPairGenerator.getInstance("Ed25519");
        var key = generator.generateKeyPair().getPublic();
        String blob = Base64.getEncoder().encodeToString(OpenSshKeys.publicBlob(key));
        String line = "ssh-ed25519 " + blob;

        String text =
                """
                # %1$s
                command="echo %1$s"
                restrict ssh-ed25519 AAAA
                ssh-rsa %2$s
                ---- BEGIN SSH2 PUBLIC KEY ----
                AAAA
                ---- BEGIN SSH2 PUBLIC KEY ----
                Comment: ignored\\
                %1$s
                %2$s
                ---- END SSH2 PUBLIC KEY ----
                \tcommand="echo %1$s",restrict\t%1$s %1$s
                %1$s
                """
                        .formatted(line, blob);

        // Only complete entries should contribute keys and source locations.
        Findings findings = detect(FileContent.ofText("authorized_keys", text));
        assertEquals(3, findings.nodes().size());
        int i = 0;
        for (int lineNumber : List.of(7, 12, 13)) {
            PublicKey found = assertInstanceOf(PublicKey.class, findings.nodes().get(i++));
            assertEquals(lineNumber, found.getDetectionContext().lineNumber());
            assertArrayEquals(key.getEncoded(), found.getPublicKeyContent().orElseThrow());
        }

        // Check the full SSH2 block range as well as the single-line keys.
        for (int n = 1; n <= 14; n++) {
            assertEquals(n >= 7 && n <= 13, findings.claimed(n), "line " + n);
        }
    }

    @Test
    void malformedSsh2BlockDoesNotHideTheNextKey() throws Exception {
        // Prepare an SSH2 block with interchangeable valid and malformed payloads.
        var key = OpenSshKeys.ed25519().getPublic();
        byte[] blob = OpenSshKeys.publicBlob(key);
        String block =
                """
                ---- BEGIN SSH2 PUBLIC KEY ----
                Comment: ignored
                %s
                ---- END SSH2 PUBLIC KEY ----
                """;

        String broken = block.formatted("AAAA");
        String valid = block.formatted(Base64.getEncoder().encodeToString(blob));

        // A malformed first block must leave the second header available.
        Findings findings = detect(FileContent.ofText("keys", broken + valid));
        assertFalse(findings.claimed(1));
        assertEquals(1, findings.nodes().size());
        PublicKey found = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
        assertEquals(5, found.getDetectionContext().lineNumber());
        assertArrayEquals(key.getEncoded(), found.getPublicKeyContent().orElseThrow());
    }

    @Test
    void truncatedSshCertificatesDoNotClaimLinesOrHideLaterSubjectsAndCas() throws Exception {
        // Follow each truncated certificate with its complete version on the next line.
        var ca = OpenSshKeys.ed25519();
        for (String algorithm : List.of("RSA", "EC")) {
            var subject = KeyPairGenerator.getInstance(algorithm).generateKeyPair().getPublic();
            String certificate = OpenSshKeys.certificate(subject, ca);
            String truncated = certificate.substring(0, certificate.length() - 8);
            String text = truncated + "\nrestrict " + certificate;
            Findings findings = detect(FileContent.ofText("keys", text));

            // Both the subject and CA keys should come from the complete certificate.
            assertFalse(findings.claimed(1));
            assertTrue(findings.claimed(2));
            assertEquals(2, findings.nodes().size());
            PublicKey certified = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
            PublicKey signer = assertInstanceOf(PublicKey.class, findings.nodes().getLast());
            assertArrayEquals(subject.getEncoded(), certified.getPublicKeyContent().orElseThrow());
            assertArrayEquals(
                    ca.getPublic().getEncoded(), signer.getPublicKeyContent().orElseThrow());
        }
    }

    @Test
    void aRequestLabelAloneCannotTurnOtherDerObjectsIntoRequests() throws Exception {
        // Give a certificate a request label without changing the encoded object.
        byte[] issued = Pkcs7Bundles.certificate("issued").getEncoded();
        String text =
                pem("CERTIFICATE REQUEST", issued) + pem("NEW CERTIFICATE REQUEST", EC_PUBLIC_KEY);

        Findings invalid = detect(FileContent.ofText("invalid.csr", text));
        assertTrue(invalid.nodes().isEmpty());
        assertFalse(invalid.claimed(1));

        // The original binary object should still decode as a certificate.
        Findings certificate = detect(FileContent.ofBytes("issued.csr", issued));
        assertInstanceOf(Certificate.class, certificate.nodes().getFirst());
    }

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
        Findings findings = detect(FileContent.ofBytes("keyring", rings));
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
        Findings findings = detect(FileContent.ofBytes("pubring.gpg", ring.getEncoded()));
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
    void onlyDecodedOpenPgpBlocksClaimTheirLines() throws Exception {
        // A truncated binary packet should leave the file unclaimed.
        var key =
                new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_6)
                        .withPrimaryKey(PGPKeyPairGenerator::generateEd25519KeyPair)
                        .build();
        byte[] truncated = Arrays.copyOf(key.getEncoded(), 12);
        assertFalse(detect(FileContent.ofBytes("bad.gpg", truncated)).claimed(1));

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
        Findings scan = detect(file);
        assertEquals(2, scan.nodes().size());
        assertInstanceOf(PrivateKey.class, scan.nodes().getFirst());
        assertInstanceOf(Credential.class, scan.nodes().getLast());
        assertFalse(scan.claimed(1));
        assertTrue(scan.claimed(2));
    }

    @Test
    void unrelatedDerIsIgnored() {
        // DigestInfo pairs an identifier with an octet string, like an encrypted key.
        byte[] digestInfo =
                Base64.getDecoder().decode("MCEwCQYFKw4DAhoFAAQUEfatjsUqKYSrqv18O1FlA3hcIHI=");
        assertEquals(List.of(), detect(FileContent.ofBytes("sig.bin", digestInfo)).nodes());
        assertFalse(detect(FileContent.ofBytes("sig.bin", digestInfo)).claimed(1));
        assertEquals(List.of(), detect(FileContent.ofBytes("x", new byte[] {0x30, 0x00})).nodes());
    }

    @Test
    void integerPairsAndMalformedPkcs1KeysAreNotClaimed() throws Exception {
        // Start with a valid RSA structure so individual fields can be varied in isolation.
        var rsa = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        var info = PrivateKeyInfo.getInstance(rsa.getPrivate().getEncoded());
        var fields = ASN1Sequence.getInstance(info.parsePrivateKey()).toArray();
        var modulus = (ASN1Integer) fields[1];

        // Signatures and DH parameters can also consist of two positive integers.
        assertIgnored(new DERSequence(ASN1Integer.FIVE, ASN1Integer.THREE));
        var large = new ASN1Integer(modulus.getValue().subtract(BigInteger.TWO));
        assertIgnored(new DERSequence(modulus, large));
        var prime = new ASN1Integer(DHStandardGroups.rfc7919_ffdhe2048.getP());
        assertIgnored(new DERSequence(prime, ASN1Integer.FIVE));
        assertIgnored(new DERSequence(modulus, ASN1Integer.ONE));
        assertIgnored(new DERSequence(modulus, ASN1Integer.TWO));
        assertIgnored(new DERSequence(new ASN1Integer(modulus.getValue().negate()), fields[2]));

        fields[0] = ASN1Integer.ONE; // Multi-prime version without otherPrimeInfos.
        assertIgnored(new DERSequence(fields));
        var multi = java.util.Arrays.copyOf(fields, 10);
        multi[9] = new DERSequence();
        assertIgnored(new DERSequence(multi));
        multi[9] = new DERSequence(new DERSequence(ASN1Integer.ONE, ASN1Integer.TWO));
        assertIgnored(new DERSequence(multi));

        // A two-prime key still needs a positive coefficient.
        fields[0] = ASN1Integer.ZERO;
        fields[8] = ASN1Integer.ZERO;
        assertIgnored(new DERSequence(fields));
    }

    @Test
    void sec1RequiresVersionOneAndACurveButThePublicPointIsOptional() throws Exception {
        // A standalone key can omit its public point when the curve is present.
        var curve = X9ObjectIdentifiers.prime256v1;
        var key = new ECPrivateKey(256, BigInteger.ONE, curve);
        var findings = detect(FileContent.ofBytes("key", key.getEncoded()));
        assertTrue(findings.claimed(1));
        assertInstanceOf(PrivateKey.class, findings.nodes().getFirst());

        // Reject missing or malformed curve parameters and invalid scalar encodings.
        assertIgnored(new ECPrivateKey(256, BigInteger.ONE));
        assertIgnored(new ECPrivateKey(256, BigInteger.ZERO, curve));
        assertIgnored(new ECPrivateKey(8, BigInteger.ONE, curve));
        assertIgnored(new ECPrivateKey(256, BigInteger.ONE, ASN1Integer.ONE));

        // Check the version and the type of the optional public point independently.
        var parameters = new DERTaggedObject(0, curve);
        assertIgnored(
                new DERSequence(
                        new ASN1Encodable[] {ASN1Integer.ZERO, key.getPrivateKey(), parameters}));
        assertIgnored(
                new DERSequence(
                        new ASN1Encodable[] {
                            ASN1Integer.ONE,
                            key.getPrivateKey(),
                            parameters,
                            new DERTaggedObject(1, ASN1Integer.ONE)
                        }));
    }

    private static void assertIgnored(ASN1Encodable object) throws Exception {
        Findings findings =
                detect(FileContent.ofBytes("invalid.der", object.toASN1Primitive().getEncoded()));
        assertTrue(findings.nodes().isEmpty());
        assertFalse(findings.claimed(1));
    }

    @Test
    void truncatedStoreIsReportedAtItsSecretValue() throws Exception {
        // Embed a truncated store in a Kubernetes Secret.
        var bag = new PKCS12SafeBagBuilder(Pkcs7Bundles.certificate("ca")).build();
        byte[] store = new PKCS12PfxPduBuilder().addData(bag).build(null, null).getEncoded();
        String truncated =
                Base64.getEncoder().encodeToString(Arrays.copyOf(store, store.length / 2));
        String yaml = "data:\n  bundle: " + truncated + "\nkind: Secret\n";

        // Keep an unreadable-store finding at the encoded value's location.
        Findings findings = detect(FileContent.ofText("manifest.yaml", yaml));
        assertEquals(1, findings.nodes().size());
        var gap = assertInstanceOf(Configuration.class, findings.nodes().getFirst());
        assertEquals("pkcs12", gap.getFormat());
        assertEquals(
                new Configuration.Setting(List.of(), "status", "unreadable", 2),
                gap.getSettings().getFirst());
        assertTrue(findings.claimed(2));
        assertFalse(findings.claimed(3));
    }

    @Test
    void certificateOnlyPkcs12BagsDoNotImplyTrust() throws Exception {
        // Export the same certificate with and without a friendly name.
        var ca = Pkcs7Bundles.certificate("standalone");
        var anonymous = new PKCS12SafeBagBuilder(ca).build();
        var named =
                new PKCS12SafeBagBuilder(ca)
                        .addBagAttribute(
                                PKCS12SafeBag.friendlyNameAttribute, new DERBMPString("issuer"))
                        .build();

        // A certificate-only export has neither a Java trust attribute nor a key entry.
        var pfx = new PKCS12PfxPduBuilder().addData(anonymous).addData(named).build(null, null);

        Findings findings = detect(FileContent.ofBytes("bundle", pfx.getEncoded()));
        assertTrue(findings.claimed(1));
        assertEquals(2, findings.nodes().size());
        assertEquals(1, identities(findings).stream().distinct().count());
        assertEquals(
                List.of("PKCS12 certBag", "PKCS12 certBag: issuer"),
                findings.nodes().stream()
                        .map(node ->
                                ((Certificate) node).getDetectionContext().keywords().getFirst())
                        .toList());

        // An embedded store keeps its alias alongside the original field's coordinates.
        String encoded = Base64.getEncoder().encodeToString(pfx.getEncoded());
        String yaml = "kind: Secret\ndata:\n  store: " + encoded + "\n";
        var embedded = detect(FileContent.ofText("manifest.yaml", yaml));
        var certificate = assertInstanceOf(Certificate.class, embedded.nodes().getLast());
        var location = certificate.getDetectionContext();
        assertEquals("PKCS12 certBag: issuer", location.keywords().getFirst());
        assertEquals("manifest.yaml", location.filePath());
        assertEquals(3, location.lineNumber());
        assertEquals(9, location.offSet());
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
    void pkcs7BundlesReportEachCertificateAtTheBundle() throws Exception {
        // Encode multiple certificates in a single bundle for both source formats.
        List<org.bouncycastle.asn1.x509.Certificate> chain =
                List.of(
                        Pkcs7Bundles.certificate("ca").toASN1Structure(),
                        Pkcs7Bundles.certificate("leaf").toASN1Structure());
        byte[] der = Pkcs7Bundles.der(chain);

        // A binary bundle has path-only evidence for every certificate, and claims the file.
        Findings binary = detect(FileContent.ofBytes("certs/chain.p7b", der));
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
        Findings pem = detect(FileContent.ofText("certs/chain.p7b", text));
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

    private static List<String> identities(Findings findings) {
        return findings.nodes().stream()
                .map(node -> ((Certificate) node).getIdentity().orElseThrow())
                .sorted()
                .toList();
    }

    @Test
    void pemAndDerCopiesOfACertificateShareItsFingerprint() throws Exception {
        // Read one certificate from both its PEM and DER representations.
        String text = new String(resource("ec-certificate.pem"), StandardCharsets.US_ASCII);
        Certificate pem =
                (Certificate) detect(FileContent.ofText("a.pem", text)).nodes().getFirst();

        byte[] der = Base64.getMimeDecoder().decode(text.replaceAll("-----[A-Z ]+-----", ""));
        Certificate binary =
                (Certificate) detect(FileContent.ofBytes("b.der", der)).nodes().getFirst();

        // Compare both identities with the digest of the original DER bytes.
        String fingerprint =
                HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(der));
        assertEquals(fingerprint, pem.getIdentity().orElseThrow());
        assertEquals(fingerprint, binary.getIdentity().orElseThrow());
        assertEquals("DER", binary.getCertificateFormat().orElseThrow());
    }

    private static byte[] resource(String name) throws Exception {
        try (var input = MaterialDetectorTest.class.getResourceAsStream("/fixtures/" + name)) {
            assertNotNull(input, "Missing test fixture: " + name);
            return input.readAllBytes();
        }
    }
}
