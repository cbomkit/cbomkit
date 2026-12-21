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
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.output.cyclondx.CBOMOptions;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.files.ScanFile;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.output.CbomBuilder;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.file.FileDetectors;
import org.pqca.scan.file.FileScanOptions;
import org.pqca.scan.file.detect.config.OpenSslConfigDetector;
import org.pqca.scan.file.detect.credentials.Confidence;
import org.pqca.scan.file.detect.credentials.CredentialDetector;
import org.pqca.scan.file.detect.material.PemDetector;

class FileAnalyzerTest {
    private static FileAnalyzer newAnalyzer(Path root, Consumer<List<INode>> findings) {
        return FileDetectors.create(new FileScanOptions(), root, findings);
    }

    private record ReportingResolver(String name) implements Resolver {
        @Override
        public void resolve(ScanContext context) {
            context.addMetadata(
                    ScanMetadata.of(
                            Map.of(name, "enabled", "last", name),
                            List.of(new CBOMOptions.Tool(name, "Example", null))));
        }
    }

    @Test
    void checksSupportUntilADetectorClaimsTheWholeFile() throws Exception {
        // Record eligibility and detection separately so a rejected detector cannot silently run.
        var calls = new ArrayList<String>();
        record Probe(String name, boolean supported, boolean wholeFile, List<String> calls)
                implements Detector {
            @Override
            public boolean supports(FileContext context) {
                calls.add("check " + name);
                return supported;
            }

            @Override
            public void detect(FileContext context) {
                calls.add("detect " + name);
                if (wholeFile) {
                    context.claimFile();
                } else {
                    context.claimMaterial(1, 1);
                }
            }
        }

        // A line claim leaves the rest of the input available, a file claim ends dispatch.
        List<Detector> detectors =
                List.of(
                        new Probe("skip", false, false, calls),
                        new Probe("line", true, false, calls),
                        new Probe("file", true, true, calls),
                        new Probe("later", true, false, calls));
        FileAnalyzer.detect(detectors, new FileContext(FileContent.ofText("input", "a\nb")));
        assertEquals(
                List.of("check skip", "check line", "detect line", "check file", "detect file"),
                calls);
    }

    @Test
    void runsAllResolversInOrderEvenForAnEmptyTree() throws Exception {
        // Two resolvers contribute their own properties and tools.
        var batches = new ArrayList<List<INode>>();
        var analyzer =
                new FileAnalyzer(
                        List.of(),
                        List.of(new ReportingResolver("first"), new ReportingResolver("second")),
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
    void evaluatesKeysCredentialsAndSettingsIndependentlyOfVisitOrder() throws Exception {
        // The key also matches the credential rules, and the token occurs in a continued setting.
        String key = OpenSshKeys.pem("none", "none", new byte[0]);
        String token = "AK" + "IA" + "BCDEFGHIJK7253QZ";
        String config = "CipherString = DEFAULT:\\\n" + token + "\nMinProtocol = TLSv1.2\n" + key;
        List<Detector> detectors =
                List.of(
                        new PemDetector(),
                        new CredentialDetector(Confidence.DEFAULT),
                        new OpenSslConfigDetector());

        // A configuration visited first must still exclude all sensitive lines at evaluation.
        for (var order : List.of(detectors, detectors.reversed())) {
            var context = new FileContext(FileContent.ofText("openssl.cnf", config));
            FileAnalyzer.detect(order, context);
            var nodes = context.evaluate();
            assertEquals(3, nodes.size());
            assertInstanceOf(PrivateKey.class, nodes.getFirst());
            assertInstanceOf(Credential.class, nodes.get(1));
            var settings = assertInstanceOf(Configuration.class, nodes.getLast()).getSettings();
            assertEquals(
                    List.of(new Configuration.Setting(List.of(), "MinProtocol", "TLSv1.2", 3)),
                    settings);
        }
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

            // Only the resolver can determine whether the certificate is a trust anchor.
            analyzer.finish();
            assertEquals(1, nodes.size());
            var ca = assertInstanceOf(Certificate.class, nodes.getFirst());
            assertEquals(
                    order.contains(selection),
                    ca.getProperties().contains(new AssetProperty("cbomkit:trustAnchor", "true")));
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
