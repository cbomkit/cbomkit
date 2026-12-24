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
package org.pqca.scan.file.detect.kubernetes;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.fixture.Pkcs7Bundles.pem;
import static org.pqca.scan.file.detect.DetectorTestSupport.*;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.bouncycastle.pkcs.PKCS12PfxPduBuilder;
import org.bouncycastle.pkcs.PKCS12SafeBagBuilder;
import org.bouncycastle.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.detect.EmbeddedContext;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;

class KubernetesDetectorTest {
    @ParameterizedTest
    @ValueSource(strings = {"\n", "\r\n", "\r"})
    void forwardsDecodedBytesAndSourceRangesWithoutAssumingAFormat(String newline)
            throws Exception {
        // A manifest can carry arbitrary binary data, including an unknown format.
        String text = String.join(newline, "kind: Secret", "data:", "  blob: AAECAw==");
        var file = FileContent.ofText("secret.yaml", text);
        var detector = new KubernetesDetector();
        var locations = new ArrayList<FindingLocation>();

        // Capture the input a configured embedded detector would receive.
        detector.detect(
                file,
                (bytes, location) -> {
                    assertArrayEquals(new byte[] {0, 1, 2, 3}, bytes);
                    locations.add(location);
                });
        int start = text.indexOf("AAECAw==");
        assertEquals(
                List.of(FindingLocation.line(3).atColumn(8).withPrimaryBytes(start, start + 8)),
                locations);
    }

    @Test
    void scalarPositionsAccountForSupplementaryCharacters() throws Exception {
        // SnakeYAML counts code points, Java indexes UTF-16, and credential matches use UTF-8.
        String text =
                "kind: Secret\r\nmetadata: {name: 'clé 🔑'}\r\ndata: {one: AQID, two: BAUG}\r\n";
        var file = FileContent.ofText("secret.yaml", text);
        var locations = new ArrayList<FindingLocation>();
        new KubernetesDetector().detect(file, (bytes, location) -> locations.add(location));

        // Each value should occupy just its four encoded characters.
        int first = text.indexOf("AQID");
        int second = text.indexOf("BAUG");
        assertEquals(
                List.of(file.span(first, first + 4), file.span(second, second + 4)), locations);
    }

    @Test
    void aWireGuardFieldLeavesASiblingCredentialVisible() {
        // Both findings share a physical line in the original Secret.
        String config = "[Peer]\nPublicKey = " + Base64.getEncoder().encodeToString(new byte[32]);
        String encoded =
                Base64.getEncoder().encodeToString(config.getBytes(StandardCharsets.UTF_8));
        String token = "AK" + "IA" + "BCDEFGHIJK7253QZ";
        String json =
                """
                {"kind":"Secret","data":{"wg0.conf":"%s"},"stringData":{"token":"%s"}}
                """
                        .formatted(encoded, token);

        // Embedded evidence points at the opening quote of the encoded scalar.
        var findings = scan(FileContent.ofText("secret.json", json));
        assertEquals(2, findings.nodes().size());
        var peer = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
        assertEquals(1, peer.getDetectionContext().lineNumber());
        assertEquals(json.indexOf(encoded) - 1, peer.getDetectionContext().offSet());
        var credential = assertInstanceOf(Credential.class, findings.nodes().getLast());
        assertEquals(1, credential.getDetectionContext().lineNumber());
    }

    @Test
    void propagatesFailuresFromEmbeddedDetectors() {
        // The YAML reader also uses IllegalArgumentException for malformed input.
        var file = FileContent.ofText("secret.yaml", "kind: Secret\ndata:\n  blob: AAECAw==\n");
        var failure = new IllegalArgumentException("Embedded detector failed");
        EmbeddedContext context =
                (bytes, location) -> {
                    throw failure;
                };

        // A failure after decoding must reach the caller.
        var detector = new KubernetesDetector();
        assertSame(
                failure,
                assertThrows(IllegalArgumentException.class, () -> detector.detect(file, context)));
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
        Findings findings = scan(FileContent.ofText("keys.yaml", yaml));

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

        // The enclosing document only covers the field and retains its exact column.
        var findings = scan(manifest);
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
        Findings findings = scan(FileContent.ofText("manifest", manifest));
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
        Findings findings = scan(FileContent.ofText("manifest.yaml", yaml));
        assertEquals(1, findings.nodes().size());
        assertInstanceOf(Credential.class, findings.nodes().getFirst());
        assertFalse(findings.claimed(3));
        assertTrue(findings.claimed(5));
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
        Findings findings = scan(FileContent.ofText("manifest.yaml", yaml));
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
        Findings findings = scan(file);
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
        Findings findings = scan(FileContent.ofText("lists.yaml", yaml));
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

        Findings findings = scan(FileContent.ofText("lists.yaml", yaml));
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
        Findings findings = scan(FileContent.ofText("keys.yaml", yaml));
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
        Findings findings = scan(FileContent.ofText(".kube/config", config));
        assertEquals(3, findings.nodes().size());
        assertEquals(
                7, ((PrivateKey) findings.nodes().getFirst()).getDetectionContext().lineNumber());
        assertEquals(3, ((Certificate) findings.nodes().get(1)).getDetectionContext().lineNumber());
        assertEquals(
                6, ((Certificate) findings.nodes().getLast()).getDetectionContext().lineNumber());
        assertFalse(findings.claimed(8));
    }

    @Test
    void truncatedStoreCoversItsSecretValueWithoutAddingFindings() throws Exception {
        // Embed a truncated store in a Kubernetes Secret.
        var bag = new PKCS12SafeBagBuilder(Pkcs7Bundles.certificate("ca")).build();
        byte[] store = new PKCS12PfxPduBuilder().addData(bag).build(null, null).getEncoded();
        String truncated =
                Base64.getEncoder().encodeToString(Arrays.copyOf(store, store.length / 2));
        String yaml = "data:\n  bundle: " + truncated + "\nkind: Secret\n";

        // The recognized store still protects the encoded value from other detectors.
        Findings findings = scan(FileContent.ofText("manifest.yaml", yaml));
        assertTrue(findings.nodes().isEmpty());
        assertTrue(findings.claimed(2));
        assertFalse(findings.claimed(3));
    }
}
