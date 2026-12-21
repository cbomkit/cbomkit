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

import com.ibm.mapper.model.INode;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import org.pqca.files.FileTree;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.file.detect.config.OpenSslConfigDetector;
import org.pqca.scan.file.detect.credentials.Confidence;
import org.pqca.scan.file.detect.credentials.CredentialDetector;
import org.pqca.scan.file.detect.material.CcadbSnapshot;
import org.pqca.scan.file.detect.material.CertificateInventory;
import org.pqca.scan.file.detect.material.MaterialDetector;
import org.pqca.scan.file.detect.material.TrustStoreLocations;

/** Streams per-file findings and resolves certificate relationships across the whole tree. */
public final class FileAnalyzer {
    private FileAnalyzer() {}

    private record FileScanMetadata(@Nonnull LocalDate ccadbDate) implements ScanMetadata {
        @Override
        @Nonnull
        public Map<String, String> properties() {
            return Map.of("cbomkit:ccadbDate", ccadbDate.toString());
        }
    }

    /**
     * @param confidence the lowest confidence of the credentials to report
     * @param ccadb a local snapshot, or {@code null} to use the bundled one
     * @param trustStores the trust locations and CA selections for this scan
     * @param findings receives batches of nodes as they become available
     */
    @Nonnull
    public static ScanMetadata analyze(
            @Nonnull FileTree tree,
            @Nonnull Confidence confidence,
            @Nullable Path ccadb,
            @Nonnull TrustStoreLocations trustStores,
            @Nonnull Consumer<List<INode>> findings)
            throws IOException {
        // Claim key and certificate blocks first so later detectors skip them.
        List<Detector> detectors =
                List.of(
                        new MaterialDetector(),
                        new CredentialDetector(confidence),
                        new OpenSslConfigDetector());

        // Keep line claims local to each file and collect certificates across files.
        final var certificates = new CertificateInventory();
        tree.forEach(file -> {
            Optional<FileContent> content = FileContent.read(file);
            if (content.isPresent()) {
                trustStores.readConfiguration(content.get());
                Findings local = new Findings(certificates::add);
                for (Detector detector : detectors) {
                    detector.detect(content.get(), local);
                }

                List<INode> nodes = local.nodes();
                if (!nodes.isEmpty()) {
                    findings.accept(nodes);
                }
            }
        });

        // Avoid loading the index for a scan without certificates. Always check an explicit file.
        if (certificates.isEmpty() && ccadb == null) {
            return ScanMetadata.EMPTY;
        }

        // Report the snapshot date even when an explicit snapshot was only validated.
        CcadbSnapshot snapshot = CcadbSnapshot.load(ccadb);
        if (!certificates.isEmpty()) {
            findings.accept(certificates.resolve(snapshot, trustStores));
        }
        return new FileScanMetadata(snapshot.date());
    }
}
