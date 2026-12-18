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
package org.pqca.detect;

import static org.junit.jupiter.api.Assertions.*;

import org.cyclonedx.Version;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.LifecycleChoice;
import org.cyclonedx.model.Service;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.detect.keys.TrustStoreLocations;
import org.pqca.files.FileTree;
import org.pqca.files.ScanCoverage;
import org.pqca.files.ScanFile;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.ScanRequest.Confidence;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

class FileAnalyzerTest {
    @Test
    void reportsNameCbomkitAndTheGivenPhase() throws Exception {
        Bom bom =
                FileAnalyzer.analyze(
                        visitor -> {}, LifecycleChoice.Phase.POST_BUILD, Version.VERSION_17);
        List<Service> tools = bom.getMetadata().getToolChoice().getServices();
        assertEquals(List.of("CBOMkit"), tools.stream().map(Service::getName).toList());
        assertEquals("PQCA", tools.getFirst().getProvider().getName());
        assertEquals(
                List.of(LifecycleChoice.Phase.POST_BUILD),
                bom.getMetadata().getLifecycles().getLifecycleChoice().stream()
                        .map(LifecycleChoice::getPhase)
                        .toList());
    }

    @Test
    void anUnknownPhaseIsLeftOut() throws Exception {
        Bom bom = FileAnalyzer.analyze(visitor -> {}, null, Version.VERSION_16);
        assertNull(bom.getMetadata().getLifecycles());
        assertNotNull(bom.getMetadata().getTimestamp());
    }

    @Test
    void mixedCertificateFormatsAreOmittedInEitherWalkOrder(@TempDir Path root) throws Exception {
        byte[] certificate = Pkcs7Bundles.certificate("ca").getEncoded();
        Path pem =
                Files.writeString(
                        root.resolve("ca.pem"), Pkcs7Bundles.pem("CERTIFICATE", certificate));
        Path der = Files.write(root.resolve("ca.der"), certificate);
        List<ScanFile> copies = List.of(new ScanFile("ca.pem", pem), new ScanFile("ca.der", der));

        for (var order : List.of(copies, copies.reversed())) {
            FileTree tree =
                    visitor -> {
                        for (ScanFile file : order) {
                            visitor.visit(file);
                        }
                    };
            Bom bom = FileAnalyzer.analyze(tree, null, Version.VERSION_17);
            var certificates =
                    bom.getComponents().stream()
                            .filter(c -> c.getCryptoProperties().getCertificateProperties() != null)
                            .toList();
            assertEquals(1, certificates.size());
            var merged = certificates.getFirst();
            assertEquals(2, merged.getEvidence().getOccurrences().size());
            assertNull(merged.getCryptoProperties().getCertificateProperties().getCertificateFormat());
        }
    }

    @Test
    void fileReadFailuresAreRecoverableButTraversalFailuresAreFatal(@TempDir Path root) throws Exception {
        Path plain = Files.writeString(root.resolve("plain"), "hello");
        var err = new StringWriter();
        var options = new ScanCoverage.Options(new PrintWriter(err, true), true);
        var stores = new TrustStoreLocations(List.of(), root);
        FileTree partial = visitor -> {
            visitor.visit(new ScanFile("deleted", root.resolve("deleted")));
            visitor.visit(new ScanFile("plain", plain));
        };
        FileAnalyzer.analyze(partial, null, Version.VERSION_17, Confidence.DEFAULT,
                null, stores, options.start());
        assertTrue(err.toString().contains("deleted (unreadable)"));
        assertTrue(err.toString().contains("examined=1, ignored=0, skipped=1"));
        FileTree fatal = visitor -> {
            visitor.visit(new ScanFile("plain", plain));
            throw new IOException("traversal failed");
        };
        var failure = assertThrows(IOException.class, () -> FileAnalyzer.analyze(
                fatal, null, Version.VERSION_17, Confidence.DEFAULT, null, stores, options.start()));
        assertEquals("traversal failed", failure.getMessage());
    }
}
