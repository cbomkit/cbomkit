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
import com.ibm.mapper.model.INode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.files.FileTree;
import org.pqca.files.ScanFile;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.output.CbomBuilder;
import org.pqca.scan.file.detect.credentials.Confidence;
import org.pqca.scan.file.detect.material.TrustStoreLocations;

class FileAnalyzerTest {
    @Test
    void emitsFindingsDuringTheWalkWithoutLoadingACertificateIndex(@TempDir Path root)
            throws Exception {
        // Check the callback before the tree offers the next file.
        Path config = Files.writeString(root.resolve("openssl.cnf"), "MinProtocol = TLSv1.2\n");
        var batches = new ArrayList<List<INode>>();
        FileTree tree =
                visitor -> {
                    visitor.visit(new ScanFile("a/openssl.cnf", config));
                    assertEquals(1, batches.size());
                    visitor.visit(new ScanFile("b/openssl.cnf", config));
                };

        // The analyzer leaves the nodes separate for the report collector.
        var metadata =
                FileAnalyzer.analyze(
                        tree,
                        Confidence.DEFAULT,
                        null,
                        new TrustStoreLocations(List.of(), root),
                        batches::add);
        assertEquals(2, batches.size());
        assertInstanceOf(Configuration.class, batches.getFirst().getFirst());
        assertTrue(metadata.properties().isEmpty());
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
            FileTree tree =
                    visitor -> {
                        for (ScanFile file : order) {
                            visitor.visit(file);
                        }
                    };
            Path output = root.resolve("report.json");
            var builder = new CbomBuilder(Version.VERSION_17);
            var metadata =
                    FileAnalyzer.analyze(
                            tree,
                            Confidence.DEFAULT,
                            null,
                            new TrustStoreLocations(List.of(), root),
                            builder::add);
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
