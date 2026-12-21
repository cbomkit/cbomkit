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

class FileAnalyzerTest {
    private static FileAnalyzer newAnalyzer(Path root, Consumer<List<INode>> findings) {
        return new FileAnalyzer(FileDetectors.create(new FileScanOptions(), root), findings);
    }

    private record ReportingDetector(String name) implements Detector {
        @Override
        public void detect(FileContent file, Findings findings) {
            fail("An empty walk should only call finish");
        }

        @Override
        public ScanMetadata finish(Consumer<List<INode>> findings) {
            findings.accept(List.of(new Credential(name, "config.env", 1)));
            return ScanMetadata.of(
                    Map.of(name, "enabled", "last", name),
                    List.of(new CBOMOptions.Tool(name, "Example", null)));
        }
    }

    @Test
    void finishesAllDetectorsInOrderEvenForAnEmptyTree() throws Exception {
        // Two detectors contribute their own findings, properties and tools.
        var batches = new ArrayList<List<INode>>();
        var analyzer =
                new FileAnalyzer(
                        List.of(new ReportingDetector("first"), new ReportingDetector("second")),
                        batches::add);

        // Finishing preserves registration order and the last value of a shared property.
        var metadata = analyzer.finish();
        assertEquals(
                List.of("first", "second"),
                batches.stream().map(batch -> batch.getFirst().asString()).toList());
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
