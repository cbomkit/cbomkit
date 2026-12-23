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

import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PrivateKey;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.ByteArrayOutputStream;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.detect.credentials.Confidence;
import org.pqca.scan.file.detect.credentials.CredentialDetector;
import org.pqca.scan.file.detect.debian.DebianTrustDetector;
import org.pqca.scan.file.detect.keystore.KeyStoreDetector;
import org.pqca.scan.file.detect.openssh.OpenSshDetector;
import org.pqca.scan.file.detect.openssl.OpenSslConfigDetector;
import org.pqca.scan.file.material.ObservedCertificate;

class DetectorChainTest {
    @Test
    void runsDetectorsInOrderUntilAFindingCoversTheWholeFile() throws Exception {
        // Record each visit, including detectors that have no findings.
        var calls = new ArrayList<String>();
        record TestDetector(String name, @Nullable FindingLocation location, List<String> calls)
                implements Detector<KeyContext> {
            @Override
            public void detect(@Nonnull FileContent file, @Nonnull KeyContext context) {
                calls.add(name);
                if (location != null) {
                    context.addKey(new PrivateKey(file.location(location), name), location);
                }
            }
        }

        // A single line leaves the rest of the file available. A whole-file finding ends dispatch.
        var line = FindingLocation.line(1);
        var detectors =
                List.of(
                        new TestDetector("skip", null, calls),
                        new TestDetector("line", line, calls),
                        new TestDetector("file", FindingLocation.wholeFile(), calls),
                        new TestDetector("later", line, calls));
        var chain = new DetectorChain(detectors);
        chain.detect(new FileContext(FileContent.ofText("input", "a\nb")));
        assertEquals(List.of("skip", "line", "file"), calls);
    }

    @Test
    void armoredContextsShareBlocksOnlyWithinOneFileContext() {
        // Detectors share the blocks cached for this file context.
        var file =
                FileContent.ofText("keys", "-----BEGIN EXAMPLE-----\nabc\n-----END EXAMPLE-----");
        ArmoredMaterialContext context = new FileContext(file);
        var blocks = context.armoredBlocks();
        assertEquals(1, blocks.size());
        assertSame(blocks, context.armoredBlocks());

        // A separate analysis of the same content has its own block list.
        ArmoredKeyContext other = new FileContext(file);
        assertEquals(blocks, other.armoredBlocks());
        assertNotSame(blocks, other.armoredBlocks());
    }

    @Test
    void textDetectorsSkipBinaryInputsAndRespectConfigurationNames() throws Exception {
        // A familiar file name cannot make binary data suitable for text scanning.
        var chain =
                new DetectorChain(
                        List.of(
                                new CredentialDetector(Confidence.DEFAULT),
                                new OpenSslConfigDetector()));
        var binary = new FileContext(FileContent.ofBytes("openssl.cnf", new byte[] {0, 1}));
        chain.detect(binary);
        assertTrue(binary.evaluate().isEmpty());

        // A directive in an unrelated text file must not create an OpenSSL configuration.
        var text = new FileContext(FileContent.ofText("notes.txt", "MinProtocol = TLSv1.2\n"));
        chain.detect(text);
        assertTrue(text.evaluate().isEmpty());
    }

    @Test
    void aKeyFindingCoversOnlyItsReportedLines() {
        // Report a key that covers only the middle three lines.
        var file = FileContent.ofText("keys", "before\nstart\nmiddle\nend\nafter\n");
        var context = new FileContext(file);
        var location = FindingLocation.lines(2, 4);
        var key = new PrivateKey(file.location(location), "PEM");
        context.addKey(key, location);

        // FileContext retains the finding and both inclusive boundaries in one operation.
        assertEquals(List.of(key), context.evaluate());
        assertFalse(context.wholeFileCovered());
        for (int line = 1; line <= 5; line++) {
            assertEquals(line >= 2 && line <= 4, context.covered(line), "line " + line);
        }
    }

    @Test
    void aCertificateFindingKeepsTheOriginalObservationForPostProcessing() throws Exception {
        // Report a DER certificate that covers the whole file.
        var holder = Pkcs7Bundles.certificate("root");
        var file = FileContent.ofBytes("root.der", holder.getEncoded());
        var location = FindingLocation.wholeFile();
        var certificate = ObservedCertificate.from(holder, "DER", file.location(location));
        var context = new FileContext(file);
        context.addCertificate(certificate, location);

        // Coverage takes effect immediately, while publication waits for issuer resolution.
        assertTrue(context.wholeFileCovered());
        assertTrue(context.evaluate().isEmpty());
        assertSame(certificate, context.certificates().getFirst());
    }

    @Test
    void invalidLineRangesCannotBeReportedAsWholeFileFindings() {
        assertThrows(IllegalArgumentException.class, () -> FindingLocation.line(0));
        assertThrows(IllegalArgumentException.class, () -> FindingLocation.lines(2, 1));
        assertThrows(
                IllegalArgumentException.class, () -> FindingLocation.lines(1, Integer.MAX_VALUE));
        assertThrows(IllegalArgumentException.class, () -> FindingLocation.ranges(List.of()));
        assertThrows(IllegalArgumentException.class, () -> FindingLocation.line(1).atColumn(-1));
    }

    @Test
    void primaryByteOffsetsAreIndependentOfTheEvidenceColumn() {
        var line = FindingLocation.line(2);
        assertThrows(IllegalArgumentException.class, () -> line.withPrimaryBytes(-1, 2));
        assertThrows(IllegalArgumentException.class, () -> line.withPrimaryBytes(3, 2));

        // Setting either coordinate must preserve the other.
        var location = line.withPrimaryBytes(8, 15).atColumn(3);
        assertEquals(new FindingLocation.ByteRange(8, 15), location.primaryBytes());
        assertEquals(line.atColumn(3).withPrimaryBytes(8, 15), location);
    }

    @Test
    void aLocationKeepsItsPrimaryRangeAndGapsWhenTheInputListChanges() {
        // The primary range comes first even if a related part precedes it in the file.
        var ranges = new ArrayList<>(List.of(LineRange.of(10, 12), LineRange.of(3, 4)));
        var location = FindingLocation.ranges(ranges).atColumn(7);
        ranges.clear();

        // Both coverage and evidence use the original ranges.
        assertEquals(LineRange.of(10, 12), location.primary());
        assertTrue(location.contains(4));
        assertFalse(location.contains(5));
        assertTrue(location.contains(10));
        var evidence = FileContent.ofText("input", "").location(location);
        assertEquals(10, evidence.lineNumber());
        assertEquals(7, evidence.offSet());
    }

    @Test
    void materialSuppressesOnlyCredentialsStartingOnItsLines() {
        // The same key covers one primary position and one supporting part.
        var file = FileContent.ofText("input", "a\nb\nc\nd\ne\n");
        var context = new FileContext(file);
        context.addCredential("overlapping", FindingLocation.line(2));
        context.addCredential(
                "independent", FindingLocation.ranges(LineRange.of(4, 5), LineRange.of(2, 2)));
        var location = FindingLocation.line(2);
        context.addKey(new PrivateKey(file.location(location), "PEM"), location);

        // The second credential keeps its own position and the gap stays available.
        var nodes = context.evaluate();
        assertEquals(2, nodes.size());
        var credential = assertInstanceOf(Credential.class, nodes.getLast());
        assertEquals("independent", credential.asString());
        assertEquals(4, credential.getDetectionContext().lineNumber());
        assertFalse(context.covered(3));
    }

    @Test
    void materialWithinALineHidesOnlyCredentialsInsideItsBytes() {
        // A key occupies bytes 10 to 20 of a line that also holds an unrelated credential.
        var file = FileContent.ofText("input", "x".repeat(30) + "\nCipherString = DEFAULT\n");
        var context = new FileContext(file);
        var line = FindingLocation.line(1);
        context.addCredential("inside", line.withPrimaryBytes(12, 18));
        context.addCredential("beside", line.withPrimaryBytes(22, 28));
        context.addCredential("overlapping", line.withPrimaryBytes(18, 24));
        context.addCredential("unknown-bytes", line);
        var key = line.withPrimaryBytes(10, 20);
        context.addKey(new PrivateKey(file.location(key), "JWK"), key);

        // Only a captured value entirely within the key is part of it.
        assertEquals(
                List.of("beside", "overlapping", "unknown-bytes"),
                context.evaluate().stream()
                        .filter(Credential.class::isInstance)
                        .map(INode::asString)
                        .toList());

        // The key's line can still hold part of a secret, so it is not a safe setting.
        assertTrue(context.covered(1));
        assertFalse(context.covered(2));
    }

    @Test
    void anEmptySpanReportsMaterialWithoutCoveringItsText() {
        // A public key is not a credential, so credentials and settings around it stay visible.
        var file = FileContent.ofText("input", "x".repeat(30) + "\n" + "y".repeat(30));
        var context = new FileContext(file);
        context.addCredential("inside", FindingLocation.line(1).withPrimaryBytes(12, 18));
        var key = FindingLocation.line(2).withPrimaryBytes(40, 40);
        context.addKey(new PrivateKey(file.location(key), "JWK"), key);
        assertEquals(2, context.evaluate().size());
        assertFalse(context.covered(2));
    }

    @Test
    void privateKeySuppressesOnlyContainedValuesOnTheSameLine() {
        // Nested values can arrive on either side of the private-key finding.
        var context = new FileContext(FileContent.ofText("input", "0123456789"));
        var line = FindingLocation.line(1);
        context.addCredential("first", line.withPrimaryBytes(2, 4));
        context.addCredential("private-key", line.withPrimaryBytes(2, 8));
        context.addCredential("second", line.withPrimaryBytes(6, 8));

        // Partial overlap, adjacency and a shared line alone leave separate credentials visible.
        context.addCredential("partial", line.withPrimaryBytes(1, 3));
        context.addCredential("adjacent", line.withPrimaryBytes(8, 10));
        context.addCredential("line-only", line);
        assertEquals(
                List.of("private-key", "partial", "adjacent", "line-only"),
                context.evaluate().stream().map(INode::asString).toList());
    }

    @Test
    void nestedCredentialStillHidesItsSupportingSetting() throws Exception {
        // The token is inside the key, but its supporting secret is in a separate directive.
        String token = "AK" + "IA" + "BCDEFGHIJK7253QZ";
        String value = "q7Xk2Lm9Rt4Vb8Nz3Wc6";
        String text =
                """
                -----BEGIN PRIVATE KEY-----
                %s
                %s
                -----END PRIVATE KEY-----
                CipherString = aws_secret_access_key = %s
                MinProtocol = TLSv1.3
                """
                        .formatted(
                                "QkFz".repeat(16),
                                token,
                                value + new StringBuilder(value).reverse());
        var file = FileContent.ofText("openssl.cnf", text);
        List<Detector<? super Detector.Findings>> detectors =
                List.of(new CredentialDetector(Confidence.DEFAULT), new OpenSslConfigDetector());

        // Both detector orders must hide the secret while retaining the safe directive.
        for (var order : List.of(detectors, detectors.reversed())) {
            var context = new FileContext(file);
            new DetectorChain(order).detect(context);
            var nodes = context.evaluate();
            assertTrue(context.covered(5));
            assertEquals(2, nodes.size());
            assertEquals(
                    "private-key", assertInstanceOf(Credential.class, nodes.getFirst()).asString());
            var config = assertInstanceOf(Configuration.class, nodes.getLast());
            assertEquals(
                    List.of(new Setting(List.of(), "MinProtocol", "TLSv1.3", 6)),
                    config.getSettings());
        }
    }

    @Test
    void wholeFileCredentialHidesSettingsAndAllowsFurtherDetection() {
        // A bare CR separates settings, while a trailing newline adds no physical line.
        var file = FileContent.ofText("openssl.cnf", "first\rMinProtocol = TLSv1.2\n");
        var context = new FileContext(file);
        context.addCredential("token", FindingLocation.wholeFile());
        assertFalse(context.wholeFileCovered());
        assertTrue(context.covered(1));
        assertTrue(context.covered(2));
        assertFalse(context.covered(3));

        // Filtering the only setting leaves no empty configuration behind.
        new OpenSslConfigDetector().detect(file, context);
        var nodes = context.evaluate();
        assertEquals(1, nodes.size());
        assertEquals(
                1,
                assertInstanceOf(Credential.class, nodes.getFirst())
                        .getDetectionContext()
                        .lineNumber());
    }

    @Test
    void sensitiveHeadersAndContinuedValuesHideTheirSettingsAndAssets() {
        // Report all settings before either sensitive location is known.
        String text =
                """
                [hid\\
                den]
                MinProtocol = TLSv1.2
                Groups = X25519
                [safe] # TLS settings
                default_md = sha\\
                256
                1.MaxProtocol = "TLSv1.3"
                """;
        var file = FileContent.ofText("openssl.cnf", text);
        var context = new FileContext(file);
        new OpenSslConfigDetector().detect(file, context);

        // A credential covers part of the header. A key covers the end of the digest value.
        context.addCredential("token", FindingLocation.line(2));
        var key = FindingLocation.line(7);
        context.addKey(new PrivateKey(file.location(key), "PEM"), key);

        // The unrelated line between MaxProtocol and its header must not hide that setting.
        var config = assertInstanceOf(Configuration.class, context.evaluate().getLast());
        assertEquals(
                List.of(new Setting(List.of("safe"), "MaxProtocol", "TLSv1.3", 8)),
                config.getSettings());
        assertEquals(List.of("TLSv1.3"), config.getAssets().stream().map(INode::asString).toList());
        var evidence =
                assertInstanceOf(ILocatedNode.class, config.getAssets().getFirst())
                        .getDetectionContext();
        assertEquals("openssl.cnf", evidence.filePath());
        assertEquals(8, evidence.lineNumber());
        assertEquals(List.of("safe:MaxProtocol"), evidence.keywords());
        assertFalse(context.covered(8));
    }

    @Test
    void groupsSettingsByFormatAndResolvesOnlyOpenSslDirectives() {
        // Interleave two formats that use the same directive name.
        var context = new FileContext(FileContent.ofText("example", "a\nb\nc\n"));
        var min = new Setting(List.of(), "MinProtocol", "TLSv1.2");
        var max = new Setting(List.of(), "MaxProtocol", "TLSv1.3");
        context.addSetting("openssl", min, FindingLocation.line(1));
        context.addSetting("other", min, FindingLocation.line(2));
        context.addSetting("openssl", max, FindingLocation.line(3));

        // Preserve the order of the formats and of the settings within each format.
        var nodes = context.evaluate();
        assertEquals(2, nodes.size());
        var openssl = assertInstanceOf(Configuration.class, nodes.getFirst());
        assertEquals("openssl", openssl.getFormat());
        assertEquals(
                List.of(
                        new Setting(List.of(), "MinProtocol", "TLSv1.2", 1),
                        new Setting(List.of(), "MaxProtocol", "TLSv1.3", 3)),
                openssl.getSettings());
        assertEquals(2, openssl.getAssets().size());
        var other = assertInstanceOf(Configuration.class, nodes.getLast());
        assertEquals("other", other.getFormat());
        assertEquals(
                List.of(new Setting(List.of(), "MinProtocol", "TLSv1.2", 2)), other.getSettings());
        assertTrue(other.getAssets().isEmpty());
    }

    @Test
    void aWholeFileSettingDependsOnEveryLineWithoutReservingThem() {
        // A setting can describe the entire input even when its source has no line numbers.
        var context = new FileContext(FileContent.ofText("example", "a\nb\n"));
        var setting = new Setting(List.of(), "Groups", "X25519");
        context.addSetting("openssl", setting, FindingLocation.wholeFile());
        assertFalse(context.wholeFileCovered());
        var config = assertInstanceOf(Configuration.class, context.evaluate().getFirst());
        assertEquals(List.of(setting), config.getSettings());

        // A later credential anywhere in the input excludes the configuration.
        context.addCredential("token", FindingLocation.line(2));
        var nodes = context.evaluate();
        assertEquals(1, nodes.size());
        assertInstanceOf(Credential.class, nodes.getFirst());
    }

    @Test
    void trustDeclarationsKeepTheirLineWithoutReservingIt() {
        // Only the enabled entry supplies a trust path.
        var file =
                FileContent.ofText("etc/ca-certificates.conf", "# header\n!off.crt\nca/on.crt\n");
        var context = new FileContext(file);
        new DebianTrustDetector(null).detect(file, context);

        // Trust selection uses the path, while the file context retains the declaration location.
        var anchor = context.trustAnchors().getFirst();
        assertEquals("usr/share/ca-certificates/ca/on.crt", anchor.path());
        assertEquals(FindingLocation.line(3), anchor.location());
        assertFalse(context.covered(3));
    }

    @Test
    void aRecognizedEmptyStoreCoversItsInputWithoutInventingFindings() throws Exception {
        // An empty store still identifies the format of the entire input.
        var store = KeyStore.getInstance("JKS");
        store.load(null, null);
        var bytes = new ByteArrayOutputStream();
        store.store(bytes, new char[0]);

        // No key or certificate is needed to establish that coverage.
        var stores = new DetectorChain(List.of(new KeyStoreDetector()));
        var context = new FileContext(FileContent.ofBytes("store", bytes.toByteArray()));
        stores.detect(context);
        assertTrue(context.wholeFileCovered());
        assertTrue(context.evaluate().isEmpty());
        assertTrue(context.certificates().isEmpty());

        // The same whole-input match inside a field leaves the parent chain free to continue.
        var parent =
                new FileContext(FileContent.ofText("manifest", "before\nstore\nafter"), stores);
        parent.detectEmbedded(bytes.toByteArray(), FindingLocation.line(2));
        assertFalse(parent.wholeFileCovered());
        assertFalse(parent.covered(1));
        assertTrue(parent.covered(2));
        assertFalse(parent.covered(3));
    }

    @Test
    void evaluatesKeysCredentialsAndSettingsIndependentlyOfVisitOrder() throws Exception {
        // The key also matches the credential rules, and the token occurs in a continued setting.
        String key = OpenSshKeys.pem("none", "none", new byte[0]);
        String token = "AK" + "IA" + "BCDEFGHIJK7253QZ";
        String config = "CipherString = DEFAULT:\\\n" + token + "\nMinProtocol = TLSv1.2\n" + key;
        List<Detector<? super Detector.Findings>> detectors =
                List.of(
                        new OpenSshDetector(),
                        new CredentialDetector(Confidence.DEFAULT),
                        new OpenSslConfigDetector());

        // A configuration visited first must still exclude all sensitive lines at evaluation.
        for (var order : List.of(detectors, detectors.reversed())) {
            var context = new FileContext(FileContent.ofText("openssl.cnf", config));
            new DetectorChain(order).detect(context);
            var nodes = context.evaluate();
            assertEquals(3, nodes.size());
            assertInstanceOf(PrivateKey.class, nodes.getFirst());
            assertInstanceOf(Credential.class, nodes.get(1));
            var settings = assertInstanceOf(Configuration.class, nodes.getLast()).getSettings();
            assertEquals(List.of(new Setting(List.of(), "MinProtocol", "TLSv1.2", 3)), settings);
        }
    }
}
