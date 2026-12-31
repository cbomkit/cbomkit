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

import com.ibm.mapper.model.AssetProperty;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.output.cyclondx.CBOMOptions;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.pqca.files.ScanFile;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.output.CbomBuilder;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.file.FileDetectors;
import org.pqca.scan.file.FileScanOptions;
import org.pqca.scan.file.ScanCoverage;
import org.pqca.scan.file.ScanCoverage.Reason;
import org.pqca.scan.file.detect.der.DerDetector;
import org.pqca.scan.file.detect.keystore.KeyStoreDetector;
import org.pqca.scan.file.detect.postprocess.CertificateIssuerResolver;
import org.pqca.scan.file.detect.postprocess.TrustAnchorResolver;

class FileAnalyzerTest {
    @Test
    void missingExtractedFileIsFatalAndDoesNotExposeSpool(@TempDir Path root) {
        var visitor =
                newAnalyzer(root, nodes -> {})
                        .visitor(new ScanCoverage(), FileAnalyzer.ReadPolicy.IMAGE);
        var file = new ScanFile("etc/key", root.resolve("spool-123"));
        assertEquals(
                "etc/key: cannot read the extracted file",
                assertThrows(IOException.class, () -> visitor.visit(file)).getMessage());
    }

    @Test
    void detectorErrorsDoNotCountAsReadFailures(@TempDir Path root) throws Exception {
        // The file can be read, but detection fails before the scan can count it.
        Detector<Detector.Findings> broken =
                (file, context) -> {
                    throw new IOException("private data");
                };
        var analyzer =
                new FileAnalyzer(
                        new DetectorChain(List.of(broken)),
                        DetectorChain.EMPTY,
                        List.of(),
                        nodes -> {});
        var coverage = new ScanCoverage();
        var visitor = analyzer.visitor(coverage, FileAnalyzer.ReadPolicy.DIRECTORY);
        var file = new ScanFile("bad\nname", Files.writeString(root.resolve("input"), "hello"));

        // Fatal errors leave the coverage totals unchanged.
        assertEquals(
                "bad\nname: detection failed",
                assertThrows(IOException.class, () -> visitor.visit(file)).getMessage());
        var counts = coverage.counts();
        assertEquals(0, counts.examined());
        assertEquals(0, counts.skipped());
    }

    @Test
    void postProcessingErrorsDoNotPrintTheirMessages() {
        var analyzer =
                new FileAnalyzer(
                        DetectorChain.EMPTY,
                        DetectorChain.EMPTY,
                        List.of(scan -> {
                            throw new IllegalStateException("private data");
                        }),
                        nodes -> {});
        assertEquals(
                "Cannot resolve findings: detection failed",
                assertThrows(IOException.class, analyzer::finish).getMessage());
    }

    @Test
    void detectorCrashesNameTheFileInsteadOfPrintingAStackTrace(@TempDir Path root)
            throws Exception {
        Detector<Detector.Findings> overflow =
                (file, context) -> {
                    throw new StackOverflowError("private data");
                };
        var analyzer =
                new FileAnalyzer(
                        new DetectorChain(List.of(overflow)),
                        DetectorChain.EMPTY,
                        List.of(scan -> {
                            throw new StackOverflowError("private data");
                        }),
                        nodes -> {});
        var file = new ScanFile("crafted.der", Files.writeString(root.resolve("input"), "hello"));
        var visitor = analyzer.visitor(new ScanCoverage(), FileAnalyzer.ReadPolicy.DIRECTORY);
        assertEquals(
                "crafted.der: detection failed",
                assertThrows(IOException.class, () -> visitor.visit(file)).getMessage());
        assertEquals(
                "Cannot resolve findings: detection failed",
                assertThrows(IOException.class, analyzer::finish).getMessage());
    }

    @Test
    void replacedFileIsNeverFollowed(@TempDir Path root) throws Exception {
        // Visit a readable file and then a link pointing to the same file.
        var skipped = new HashMap<String, String>();
        var coverage = new ScanCoverage(skipped::put);
        var visitor =
                newAnalyzer(root, nodes -> {}).visitor(coverage, FileAnalyzer.ReadPolicy.DIRECTORY);
        var target = Files.writeString(root.resolve("target"), "text");
        visitor.visit(new ScanFile("good", target));
        var alias = Files.createSymbolicLink(root.resolve("alias"), target);
        visitor.visit(new ScanFile("alias", alias, 4));

        // The target was examined once, and the alias counted as unreadable.
        assertEquals(Map.of("alias", "replaced"), skipped);
        var counts = coverage.counts();
        assertEquals(1, counts.examined());
        assertEquals(Map.of(Reason.UNREADABLE, 1L), counts.reasons());
        assertTrue(counts.partial());
    }

    @Test
    void secondSizeCheckHandlesGrowthAndTruncation(@TempDir Path root) throws Exception {
        // The listing gave both files an eligible size.
        var coverage = new ScanCoverage();
        var visitor =
                newAnalyzer(root, nodes -> {}).visitor(coverage, FileAnalyzer.ReadPolicy.DIRECTORY);
        visitor.visit(new ScanFile("shrunk", Files.createFile(root.resolve("zero")), 1));
        visitor.visit(
                new ScanFile("grew", Files.write(root.resolve("large"), new byte[4194305]), 1));

        // Classify skips using the bytes actually read.
        var counts = coverage.counts();
        assertEquals(0, counts.examined());
        assertEquals(Map.of(Reason.EMPTY, 1L, Reason.LARGE, 1L), counts.reasons());
        assertFalse(counts.partial());
    }

    private static FileAnalyzer newAnalyzer(Path root, Consumer<List<INode>> findings) {
        return FileDetectors.create(new FileScanOptions(), root, findings);
    }

    private record ReportingProcessor(String name) implements ScanPostProcessor {
        @Override
        public void process(@NonNull ScanContext context) {
            context.addMetadata(
                    ScanMetadata.of(
                            Map.of(name, "enabled", "last", name),
                            List.of(new CBOMOptions.Tool(name, "Example", null))));
        }
    }

    @Test
    void runsAllPostProcessorsInOrderEvenForAnEmptyTree() throws Exception {
        // Two post-processors contribute their own properties and tools.
        var batches = new ArrayList<List<INode>>();
        var analyzer =
                new FileAnalyzer(
                        DetectorChain.EMPTY,
                        DetectorChain.EMPTY,
                        List.of(new ReportingProcessor("first"), new ReportingProcessor("second")),
                        batches::add);

        // Finishing preserves registration order and the last value of a shared property.
        var metadata = analyzer.finish();
        assertTrue(batches.isEmpty());
        assertEquals(
                List.of("first", "second"),
                metadata.tools().stream().map(CBOMOptions.Tool::name).toList());
        assertEquals(
                Map.of("first", "enabled", "second", "enabled", "last", "second"),
                metadata.properties());
    }

    @Test
    void emitsFindingsDuringTheWalkWithoutLoadingACertificateIndex(@TempDir Path root)
            throws Exception {
        // Visit the same configuration at two distinct paths.
        Path config = Files.writeString(root.resolve("openssl.cnf"), "MinProtocol = TLSv1.2\n");
        var batches = new ArrayList<List<INode>>();
        var analyzer = newAnalyzer(root, batches::add);

        // Each visit publishes its own batch before the next file arrives.
        analyzer.visit(new ScanFile("a/openssl.cnf", config));
        assertEquals(1, batches.size());
        assertInstanceOf(Configuration.class, batches.getFirst().getFirst());
        analyzer.visit(new ScanFile("b/openssl.cnf", config));
        assertEquals(2, batches.size());

        // Finishing without certificates needs no snapshot or extra batch.
        assertTrue(analyzer.finish().properties().isEmpty());
        assertEquals(2, batches.size());
    }

    @Test
    void detectorsShareClaimedLinesOnlyWithinTheCurrentFile(@TempDir Path root) throws Exception {
        // Both the synthetic credential and the key would match a later detector.
        String token = "AK" + "IA" + "BCDEFGHIJK7253QZ";
        String key = OpenSshKeys.pem("none", "none", new byte[0]);
        Path mixed =
                Files.writeString(root.resolve("mixed"), "CipherString = " + token + "\n" + key);
        Path clean = Files.writeString(root.resolve("clean"), "MinProtocol = TLSv1.2\n");

        // The second file reuses the line number claimed by the credential in the first.
        var batches = new ArrayList<List<INode>>();
        var analyzer = newAnalyzer(root, batches::add);
        analyzer.visit(new ScanFile("a/openssl.cnf", mixed));
        analyzer.visit(new ScanFile("b/openssl.cnf", clean));
        analyzer.finish();

        // The key takes precedence over credentials, and credentials over configuration.
        assertEquals(2, batches.size());
        assertEquals(2, batches.getFirst().size());
        assertInstanceOf(PrivateKey.class, batches.getFirst().getFirst());
        assertInstanceOf(Credential.class, batches.getFirst().getLast());
        assertEquals(1, batches.getLast().size());
        assertInstanceOf(Configuration.class, batches.getLast().getFirst());
    }

    @Test
    void debianTrustSelectionAppliesInEitherOrderAndOnlyForOneScan(@TempDir Path root)
            throws Exception {
        // Use the same physical files with different paths in the scanned filesystem.
        byte[] der = Pkcs7Bundles.certificate("packaged").getEncoded();
        Path pem = Files.writeString(root.resolve("ca.crt"), Pkcs7Bundles.pem("CERTIFICATE", der));
        Path config = Files.writeString(root.resolve("ca-certificates.conf"), "mozilla/ca.crt\n");
        var certificate = new ScanFile("usr/share/ca-certificates/mozilla/ca.crt", pem);
        var selection = new ScanFile("etc/ca-certificates.conf", config);
        var unrelated = new ScanFile("other/ca-certificates.conf", config);

        // A config file outside /etc must not activate a previous scan's selection.
        for (var order :
                List.of(
                        List.of(selection, certificate),
                        List.of(certificate, selection),
                        List.of(unrelated, certificate))) {
            var nodes = new ArrayList<INode>();
            var analyzer = newAnalyzer(root, nodes::addAll);
            for (var file : order) {
                analyzer.visit(file);
            }
            assertTrue(nodes.isEmpty());

            // Trust anchor selection needs evidence from the entire scan.
            analyzer.finish();
            assertEquals(1, nodes.size());
            var ca = assertInstanceOf(Certificate.class, nodes.getFirst());
            assertEquals(
                    order.contains(selection),
                    ca.getProperties().contains(new AssetProperty("cbomkit:trustAnchor", "true")));
        }
    }

    @Test
    void debianTrustRequiresPemEvenForEnabledCrtFiles() throws Exception {
        // Both paths contain DER certificates despite their .crt extensions.
        var nodes = new ArrayList<INode>();
        var analyzer = newAnalyzer(null, nodes::addAll);
        analyzer.analyze(FileContent.ofText("etc/ca-certificates.conf", "packaged.crt\n"));
        analyzer.analyze(
                FileContent.ofBytes(
                        "usr/share/ca-certificates/packaged.crt",
                        Pkcs7Bundles.certificate("packaged").getEncoded()));
        analyzer.analyze(
                FileContent.ofBytes(
                        "usr/local/share/ca-certificates/local.crt",
                        Pkcs7Bundles.certificate("local").getEncoded()));

        // The certificates still appear in the report without the anchor designation.
        analyzer.finish();
        assertEquals(2, nodes.size());
        for (var node : nodes) {
            var ca = assertInstanceOf(Certificate.class, node);
            assertFalse(
                    ca.getProperties().contains(new AssetProperty("cbomkit:trustAnchor", "true")));
        }
    }

    @ParameterizedTest
    @CsvSource({
        ", usr/local/share/ca-certificates/team/ca.crt",
        "/usr/local/share, ca-certificates/team/ca.crt",
        "/usr/local/share/ca-certificates/team, ca.crt"
    })
    void debianLocalTrustUsesTheScanRelativePath(Path root, String path) throws Exception {
        // Scan the same local CA in an image and from different directory roots.
        byte[] der = Pkcs7Bundles.certificate("local").getEncoded();
        var nodes = new ArrayList<INode>();
        var analyzer = newAnalyzer(root, nodes::addAll);
        var file = analyzer.analyze(FileContent.ofText(path, Pkcs7Bundles.pem("CERTIFICATE", der)));

        // The declaration must match the certificate's path even inside the store.
        assertEquals(
                List.of(new FileContext.TrustAnchor(path, FindingLocation.wholeFile())),
                file.trustAnchors());
        analyzer.finish();
        var ca = assertInstanceOf(Certificate.class, nodes.getFirst());
        assertTrue(ca.getProperties().contains(new AssetProperty("cbomkit:trustAnchor", "true")));
    }

    @Test
    void certificateCopiesShareOneHolderAndKeepTheirOwnTrustAndLocations() throws Exception {
        // Put a trusted copy of the standalone certificate in a keystore.
        var ca = Pkcs7Bundles.certificate("shared");
        var store = KeyStore.getInstance("JKS");
        store.load(null, null);
        store.setCertificateEntry("anchor", new JcaX509CertificateConverter().getCertificate(ca));
        var bytes = new ByteArrayOutputStream();
        store.store(bytes, new char[0]);

        // Inspect the grouped copies after issuer and trust resolution.
        ScanPostProcessor checkCopies =
                context -> {
                    var certificates = context.certificates();
                    assertEquals(1, certificates.size());
                    var copies = context.occurrencesOf(certificates.getFirst());
                    assertEquals(2, copies.size());
                    assertSame(copies.getFirst().holder(), copies.getLast().holder());
                    assertFalse(copies.getFirst().trustedEntry());
                    assertTrue(copies.getLast().trustedEntry());
                    assertTrue(context.signingKeyKnown(copies.getLast()));
                };
        var nodes = new ArrayList<INode>();
        var analyzer =
                new FileAnalyzer(
                        new DetectorChain(List.of(new KeyStoreDetector(), new DerDetector())),
                        DetectorChain.EMPTY,
                        List.of(
                                new CertificateIssuerResolver(),
                                new TrustAnchorResolver(List.of(), null),
                                checkCopies),
                        nodes::addAll);

        // The scan groups both copies, but each file still owns just its discovery.
        var plain = analyzer.analyze(FileContent.ofBytes("ca.der", ca.getEncoded()));
        var trusted = analyzer.analyze(FileContent.ofBytes("store.jks", bytes.toByteArray()));
        analyzer.finish();
        assertEquals(1, plain.certificates().size());
        assertEquals(1, trusted.certificates().size());
        var first = plain.certificates().getFirst().node();
        var second = trusted.certificates().getFirst().node();
        assertEquals(2, nodes.size());
        assertSame(first, nodes.getFirst());
        assertSame(second, nodes.getLast());
        assertTrue(
                first.getProperties().contains(new AssetProperty("cbomkit:trustAnchor", "true")));

        // A self-signature supplies the curve for both copies without an issuer link.
        for (var copy : List.of(first, second)) {
            assertTrue(copy.getIssuers().isEmpty());
            var signature = copy.getSignatureAlgorithm().orElseThrow();
            assertTrue(signature.hasChildOfType(EllipticCurve.class).isPresent());
        }
    }

    @Test
    void mixedCertificateFormatsAreOmittedInEitherWalkOrder(@TempDir Path root) throws Exception {
        // Save two encodings of the same certificate at distinct paths.
        byte[] certificate = Pkcs7Bundles.certificate("ca").getEncoded();
        Path pem =
                Files.writeString(
                        root.resolve("ca.pem"), Pkcs7Bundles.pem("CERTIFICATE", certificate));
        Path der = Files.write(root.resolve("ca.der"), certificate);
        List<ScanFile> copies = List.of(new ScanFile("ca.pem", pem), new ScanFile("ca.der", der));

        // Reverse the walk to catch a format chosen from whichever file was visited first.
        for (var order : List.of(copies, copies.reversed())) {
            // Hold certificates until the complete set of issuers is known.
            var batches = new ArrayList<List<INode>>();
            var analyzer = newAnalyzer(root, batches::add);
            for (ScanFile file : order) {
                analyzer.visit(file);
            }
            assertTrue(batches.isEmpty());

            // Only finish publishes the deferred certificates and snapshot date.
            var metadata = analyzer.finish();
            assertEquals(1, batches.size());
            Path output = root.resolve("report.json");
            var builder = new CbomBuilder(Version.VERSION_17);
            builder.add(batches.getFirst());
            builder.tools(metadata.tools()).properties(metadata.properties()).write(output);

            // Check that merging keeps both occurrences without picking one encoding.
            var bom = new JsonParser().parse(output.toFile());
            assertTrue(
                    bom.getMetadata().getProperties().stream()
                            .anyMatch(property -> property.getName().equals("cbomkit:ccadbDate")));
            var certificates =
                    bom.getComponents().stream()
                            .filter(c -> c.getCryptoProperties().getCertificateProperties() != null)
                            .toList();
            assertEquals(1, certificates.size());
            var merged = certificates.getFirst();
            assertEquals(2, merged.getEvidence().getOccurrences().size());
            assertNull(
                    merged.getCryptoProperties().getCertificateProperties().getCertificateFormat());
        }
    }
}
