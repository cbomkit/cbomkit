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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;

import org.cyclonedx.Version;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.LifecycleChoice;
import org.cyclonedx.model.Property;
import org.pqca.detect.config.OpenSslConfigDetector;
import org.pqca.detect.credentials.CredentialDetector;
import org.pqca.detect.keys.CcadbSnapshot;
import org.pqca.detect.keys.CertificateInventory;
import org.pqca.detect.keys.KeyMaterialDetector;
import org.pqca.detect.keys.TrustStoreLocations;
import org.pqca.files.FileContent;
import org.pqca.files.FileTree;
import org.pqca.files.ScanCoverage;
import org.pqca.output.CbomWriter;
import org.pqca.scan.ScanRequest.Confidence;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

/** Runs the file detectors over every file of a tree and collects one report. */
public final class FileAnalyzer {
    private FileAnalyzer() {}

    /**
     * @param phase the lifecycle phase of the scanned files, or {@code null} if it is not known
     */
    @Nonnull
    public static Bom analyze(
            @Nonnull FileTree tree, @Nullable LifecycleChoice.Phase phase, @Nonnull Version specVersion)
            throws IOException {
        return analyze(tree, phase, specVersion, Confidence.DEFAULT);
    }

    @Nonnull
    public static Bom analyze(
            @Nonnull FileTree tree,
            @Nullable LifecycleChoice.Phase phase,
            @Nonnull Version specVersion,
            @Nonnull Confidence confidence)
            throws IOException {
        return analyze(tree, phase, specVersion, confidence, null, new TrustStoreLocations(List.of(), null));
    }

    /**
     * @param phase the lifecycle phase of the scanned files, or {@code null} if it is not known
     * @param confidence the lowest confidence of the credentials to report
     * @param ccadb a local snapshot, or {@code null} to use the bundled one
     * @param trustStores the trust locations and CA selections for this scan
     */
    @Nonnull
    public static Bom analyze(
            @Nonnull FileTree tree,
            @Nullable LifecycleChoice.Phase phase,
            @Nonnull Version specVersion,
            @Nonnull Confidence confidence,
            @Nullable Path ccadb,
            @Nonnull TrustStoreLocations trustStores)
            throws IOException {
        return analyze(tree, phase, specVersion, confidence, ccadb, trustStores, null);
    }

    public static Bom analyze(FileTree tree, @Nullable LifecycleChoice.Phase phase,
            Version specVersion, Confidence confidence, @Nullable Path ccadb,
            TrustStoreLocations trustStores, @Nullable ScanCoverage coverage) throws IOException {
        // Keys claim their blocks first, so credentials and settings never repeat them.
        List<Detector> detectors =
                List.of(
                        new KeyMaterialDetector(),
                        new CredentialDetector(confidence),
                        new OpenSslConfigDetector());
        CBOMOptions.Builder options =
                CBOMOptions.builder().specVersion(specVersion).tool(CbomWriter.TOOL);
        if (phase != null) {
            options.phase(phase);
        }
        CBOMOutputFile output =
                new CBOMOutputFileFactory(options.build()).createOutputFormat(List.of());
        var certificates = new CertificateInventory();
        tree.forEach(
                file -> {
                    Optional<FileContent> content;
                    try {
                        content = FileContent.read(file, coverage);
                    } catch (IOException unreadable) {
                        if (coverage == null) {
                            throw unreadable;
                        }
                        coverage.skip(file.path(), "unreadable");
                        return;
                    }
                    if (content.isPresent()) {
                        trustStores.readConfiguration(content.get());
                        Findings findings = new Findings(certificates::add);
                        for (Detector detector : detectors) {
                            detector.detect(content.get(), findings);
                        }
                        output.add(findings.nodes());
                        if (coverage != null) {
                            coverage.examined();
                        }
                    }
                });
        // Avoid loading the index for a scan without certificates. Always check an explicit file.
        @Nullable CcadbSnapshot snapshot = null;
        if (!certificates.isEmpty() || ccadb != null) {
            snapshot = CcadbSnapshot.load(ccadb);
            output.add(certificates.resolve(snapshot, trustStores));
        }
        Bom bom = output.getBom();
        if (snapshot != null) {
            bom.getMetadata().addProperty(new Property("cbomkit:ccadbDate", snapshot.date().toString()));
        }

        if (phase == null) {
            // CBOMOptions requires a phase and defaults to build. A directory alone doesn't
            // tell us its phase, so omit the default unless the caller supplied --phase.
            bom.getMetadata().setLifecycles(null);
        }
        if (coverage != null) {
            coverage.finish();
        }
        return bom;
    }
}
