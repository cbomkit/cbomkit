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
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.pqca.files.ScanFile;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.output.CbomBuilder;
import org.pqca.scan.file.FileDetectors;
import org.pqca.scan.file.FileScanOptions;
import org.pqca.scan.file.ScanCoverage;
import org.pqca.scan.file.ScanCoverage.Reason;
import org.pqca.scan.file.ScanCoverage.Target;
import org.pqca.scan.file.detect.der.DerDetector;
import org.pqca.scan.file.detect.keystore.KeyStoreDetector;
import org.pqca.scan.file.detect.postprocess.CertificateIssuerResolver;
import org.pqca.scan.file.detect.postprocess.TrustAnchorResolver;

class FileAnalyzerTest {
    @Nonnull
    private static FileAnalyzer analyzerWithoutDetectors(@Nonnull ScanPostProcessor... processors) {
        return new FileAnalyzer(
                DetectorChain.EMPTY,
                DetectorChain.EMPTY,
                List.of(processors),
                ReadPolicy.DIRECTORY,
                new ScanCoverage(Target.DIRECTORY),
                nodes -> fail("Unexpected findings without detectors"));
    }

    @Test
    void directoryScanContinuesAfterAFileDisappears(@Nonnull @TempDir Path root)
            throws IOException {
        // The walk recorded a size before the first file disappeared.
        var skipped = new HashMap<String, String>();
        var coverage = new ScanCoverage(Target.DIRECTORY, skipped::put);
        var analyzer =
                FileDetectors.forDirectory(new FileScanOptions(), root, coverage, nodes -> {});
        var next = Files.writeString(root.resolve("next"), "hello");
        analyzer.visit(new ScanFile("missing", root.resolve("missing"), 1, root));
        analyzer.visit(new ScanFile("next", next, Files.size(next), root));

        // Only the missing file makes the scan partial.
        assertEquals(Map.of("missing", "disappeared"), skipped);
        var counts = analyzer.finish().coverage();
        assertNotNull(counts);
        assertEquals(Target.DIRECTORY, counts.target());
        assertEquals(1, counts.examined());
        assertEquals(Map.of(Reason.UNREADABLE, 1L), counts.reasons());
        assertTrue(counts.partial());
    }

    @Test
    void countsInMemoryFilesWithoutCountingTheirEmbeddedFields() throws IOException {
        // A plugin can supply a complete file directly without a filesystem visit.
        var analyzer = analyzerWithoutDetectors();
        var file = FileContent.ofText("config", "value: YQ==");
        analyzer.analyze(file);
        analyzer.analyze(file.embedded(new byte[] {'a'}, FindingLocation.line(1)));

        // Even with no findings, the outer file was examined once.
        var counts = analyzer.finish().coverage();
        assertNotNull(counts);
        assertEquals(1, counts.examined());
        assertFalse(counts.fails(true));
    }

    @Test
    void missingExtractedFileIsFatalAndDoesNotExposeSpool(@Nonnull @TempDir Path root) {
        // Image paths and temporary storage paths differ.
        var coverage = new ScanCoverage(Target.IMAGE);
        var analyzer = FileDetectors.forImage(new FileScanOptions(), coverage, nodes -> {});
        var file = new ScanFile("etc/key", root.resolve("spool-123"));

        // Keep the storage failure available to callers without printing its path.
        var error = assertThrows(IOException.class, () -> analyzer.visit(file));
        assertEquals("etc/key: cannot read the extracted file", error.getMessage());
        assertInstanceOf(NoSuchFileException.class, error.getCause());
        assertEquals(0, coverage.counts().skipped());
    }

    @Test
    void detectorErrorsDoNotCountAsReadFailures(@Nonnull @TempDir Path root) throws Exception {
        // The file can be read, but detection fails before the scan can count it.
        var failure = new IOException("private data");
        Detector<Detector.Findings> broken =
                (file, context) -> {
                    throw failure;
                };
        var coverage = new ScanCoverage(Target.DIRECTORY);
        var analyzer =
                new FileAnalyzer(
                        new DetectorChain(List.of(broken)),
                        DetectorChain.EMPTY,
                        List.of(),
                        ReadPolicy.DIRECTORY,
                        coverage,
                        nodes -> {});
        var file = new ScanFile("bad\nname", Files.writeString(root.resolve("input"), "hello"));

        // Fatal errors leave the coverage totals unchanged.
        var error = assertThrows(IOException.class, () -> analyzer.visit(file));
        assertEquals("bad\nname: detection failed", error.getMessage());
        assertSame(failure, error.getCause());
        var counts = coverage.counts();
        assertEquals(0, counts.examined());
        assertEquals(0, counts.skipped());
    }

    @Test
    void postProcessingErrorsDoNotPrintTheirMessages() {
        // Simulate a parser failure while resolving deferred findings.
        var failure = new IllegalStateException("private data");
        var analyzer =
                analyzerWithoutDetectors(scan -> {
                    throw failure;
                });

        // Callers can inspect the original error separately from the safe diagnostic.
        var error = assertThrows(IOException.class, analyzer::finish);
        assertEquals("Cannot resolve findings: detection failed", error.getMessage());
        assertSame(failure, error.getCause());
    }

    @Test
    void stackOverflowsKeepTheirCauseAndIdentifyTheFailingStage(@Nonnull @TempDir Path root)
            throws IOException {
        // During detection the current file is known.
        var overflow = new StackOverflowError("private data");
        var analyzer = analyzerThrowing(overflow);
        var file = new ScanFile("crafted.der", Files.writeString(root.resolve("input"), "hello"));
        var detection = assertThrows(IOException.class, () -> analyzer.visit(file));
        assertEquals("crafted.der: detection failed", detection.getMessage());
        assertSame(overflow, detection.getCause());

        // A separate scan can fail during post-processing without a current file.
        var processing = assertThrows(IOException.class, analyzerThrowing(overflow)::finish);
        assertEquals("Cannot resolve findings: detection failed", processing.getMessage());
        assertSame(overflow, processing.getCause());
    }

    @Test
    void unrelatedErrorsPropagateUnchanged() {
        // A failed assertion in a detector should retain its original type.
        var assertion = new AssertionError("detector invariant");
        var analyzer = analyzerThrowing(assertion);
        var content = FileContent.ofText("input", "hello");
        assertSame(assertion, assertThrows(AssertionError.class, () -> analyzer.analyze(content)));

        // A missing dependency during post-processing must also reach the caller.
        var missing = new NoClassDefFoundError("missing dependency");
        assertSame(
                missing,
                assertThrows(NoClassDefFoundError.class, analyzerThrowing(missing)::finish));
    }

    @Nonnull
    private static FileAnalyzer analyzerThrowing(@Nonnull Error failure) {
        // Exercise the same failure through either entry point.
        Detector<Detector.Findings> detector =
                (file, context) -> {
                    throw failure;
                };
        ScanPostProcessor processor =
                scan -> {
                    throw failure;
                };
        return new FileAnalyzer(
                new DetectorChain(List.of(detector)),
                DetectorChain.EMPTY,
                List.of(processor),
                ReadPolicy.DIRECTORY,
                new ScanCoverage(Target.DIRECTORY),
                nodes -> {});
    }

    @Test
    void replacedFileIsNeverFollowed(@Nonnull @TempDir Path root) throws Exception {
        // Visit a readable file and then a link pointing to the same file.
        var skipped = new HashMap<String, String>();
        var coverage = new ScanCoverage(Target.DIRECTORY, skipped::put);
        var analyzer =
                FileDetectors.forDirectory(new FileScanOptions(), root, coverage, nodes -> {});
        var target = Files.writeString(root.resolve("target"), "text");
        analyzer.visit(new ScanFile("good", target, Files.size(target), root));
        var alias = Files.createSymbolicLink(root.resolve("alias"), target);
        analyzer.visit(new ScanFile("alias", alias, 4, root));

        // The target was examined once, and the alias counted as unreadable.
        assertEquals(Map.of("alias", "replaced"), skipped);
        var counts = coverage.counts();
        assertEquals(1, counts.examined());
        assertEquals(Map.of(Reason.UNREADABLE, 1L), counts.reasons());
        assertTrue(counts.partial());
    }

    @Test
    void secondSizeCheckHandlesGrowthAndTruncation(@Nonnull @TempDir Path root) throws Exception {
        // The listing gave both files an eligible size.
        var coverage = new ScanCoverage(Target.DIRECTORY);
        var analyzer =
                FileDetectors.forDirectory(new FileScanOptions(), root, coverage, nodes -> {});
        analyzer.visit(new ScanFile("shrunk", Files.createFile(root.resolve("zero")), 1, root));
        analyzer.visit(
                new ScanFile(
                        "grew", Files.write(root.resolve("large"), new byte[4194305]), 1, root));

        // Classify skips using the bytes actually read.
        var counts = coverage.counts();
        assertEquals(0, counts.examined());
        assertEquals(Map.of(Reason.EMPTY, 1L, Reason.LARGE, 1L), counts.reasons());
        assertFalse(counts.partial());
    }

    @Nonnull
    private static FileAnalyzer directoryAnalyzer(
            @Nonnull Path root, @Nonnull Consumer<List<INode>> findings) {
        return FileDetectors.forDirectory(
                new FileScanOptions(), root, new ScanCoverage(Target.DIRECTORY), findings);
    }

    private record ReportingProcessor(String name) implements ScanPostProcessor {
        @Override
        public void process(@Nonnull ScanContext context) {
            context.addProperty(name, "enabled");
            context.addProperty("last", name);
            context.addTool(new CBOMOptions.Tool(name, "Example", null));
        }
    }

    @Test
    void runsAllPostProcessorsInOrderEvenForAnEmptyTree() throws Exception {
        // Two post-processors contribute their own properties and tools.
        var analyzer =
                analyzerWithoutDetectors(
                        new ReportingProcessor("first"), new ReportingProcessor("second"));

        // Finishing preserves registration order and the last value of a shared property.
        var metadata = analyzer.finish();
        assertEquals(
                List.of("first", "second"),
                metadata.tools().stream().map(CBOMOptions.Tool::name).toList());
        assertEquals(
                Map.of("first", "enabled", "second", "enabled", "last", "second"),
                metadata.properties());

        // A measured empty tree still has coverage.
        assertNotNull(metadata.coverage());
        assertEquals(0, metadata.coverage().examined());
    }

    @Test
    void emitsFindingsDuringTheWalkWithoutLoadingACertificateIndex(@TempDir Path root)
            throws Exception {
        // Visit the same configuration at two distinct paths.
        Path config = Files.writeString(root.resolve("openssl.cnf"), "MinProtocol = TLSv1.2\n");
        var batches = new ArrayList<List<INode>>();
        var analyzer = directoryAnalyzer(root, batches::add);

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
        var analyzer = directoryAnalyzer(root, batches::add);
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
            var analyzer = directoryAnalyzer(root, nodes::addAll);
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
        var analyzer =
                FileDetectors.forImage(
                        new FileScanOptions(), new ScanCoverage(Target.IMAGE), nodes::addAll);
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
    void debianLocalTrustUsesTheScanRelativePath(@Nullable Path root, @Nonnull String path)
            throws Exception {
        // Scan the same local CA in an image and from different directory roots.
        byte[] der = Pkcs7Bundles.certificate("local").getEncoded();
        var nodes = new ArrayList<INode>();
        var analyzer =
                root == null
                        ? FileDetectors.forImage(
                                new FileScanOptions(),
                                new ScanCoverage(Target.IMAGE),
                                nodes::addAll)
                        : directoryAnalyzer(root, nodes::addAll);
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
                        ReadPolicy.IMAGE,
                        new ScanCoverage(Target.IMAGE),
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
            var analyzer = directoryAnalyzer(root, batches::add);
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
