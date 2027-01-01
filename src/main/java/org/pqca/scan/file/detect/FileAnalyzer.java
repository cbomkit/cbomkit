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
import java.io.IOException;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import org.pqca.files.FileTree;
import org.pqca.files.ScanFile;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.file.ScanCoverage;

/**
 * Streams findings from one file tree. Create an analyzer for each scan and call {@link #finish()}
 * once after the walk succeeds.
 */
public final class FileAnalyzer implements FileTree.Visitor {
    @Nonnull private final DetectorChain detectors;
    @Nonnull private final DetectorChain embeddedDetectors;
    @Nonnull private final List<ScanPostProcessor> postProcessors;
    @Nonnull private final ReadPolicy readPolicy;
    @Nonnull private final ScanCoverage coverage;
    @Nonnull private final ScanContext scan;

    /**
     * @param detectors detector chain for individual files
     * @param embeddedDetectors material detectors for decoded fields within each file
     * @param postProcessors steps to run after the file walk, in dependency order
     * @param readPolicy how to handle unreadable files during traversal
     * @param coverage counts shared with the file tree for this scan
     * @param output receives batches of nodes as they become available
     */
    public FileAnalyzer(
            @Nonnull DetectorChain detectors,
            @Nonnull DetectorChain embeddedDetectors,
            @Nonnull List<ScanPostProcessor> postProcessors,
            @Nonnull ReadPolicy readPolicy,
            @Nonnull ScanCoverage coverage,
            @Nonnull Consumer<List<INode>> output) {
        this.detectors = detectors;
        this.embeddedDetectors = embeddedDetectors;
        this.postProcessors = List.copyOf(postProcessors);
        this.readPolicy = readPolicy;
        this.coverage = coverage;
        this.scan = new ScanContext(output);
    }

    @Override
    public void visit(@Nonnull ScanFile file) throws IOException {
        // Skipped files have already been counted by the reader.
        var content = read(file);
        if (content.isPresent()) {
            analyze(content.get());
        }
    }

    /** Read one file, counting it as skipped if it cannot be analyzed. */
    @Nonnull
    public Optional<FileContent> read(@Nonnull ScanFile file) throws IOException {
        return readPolicy.read(file, coverage);
    }

    /** Apply the read policy to a file that a reader could not open. */
    public void unreadable(@Nonnull ScanFile file, @Nonnull IOException error) throws IOException {
        readPolicy.unreadable(file, coverage, error);
    }

    /** Count an input inside a file that an ignore pattern excluded. */
    public void ignored() {
        coverage.ignoredByPattern();
    }

    /** Evaluate one in-memory input and pass its contributions to the scan. */
    @Nonnull
    public FileContext analyze(@Nonnull FileContent file) throws IOException {
        try {
            // Let all applicable detectors contribute before evaluating overlaps.
            var context = new FileContext(file, embeddedDetectors);
            detectors.detect(context);

            // The scan retains only discoveries needed for post-processing.
            scan.accept(context);

            // Count completed files once, including in-memory inputs with no findings.
            if (!file.isEmbedded()) {
                coverage.examined();
            }
            return context;
        } catch (IOException | RuntimeException | StackOverflowError failure) {
            // Deeply nested input can exhaust the stack. Keep parser details out of the message.
            throw new IOException(file.path() + ": detection failed", failure);
        }
    }

    /** Run all post-processors before publishing deferred findings. */
    @Nonnull
    public ScanMetadata finish() throws IOException {
        try {
            // Later processors can use findings added by earlier ones.
            for (ScanPostProcessor processor : postProcessors) {
                processor.process(scan);
            }

            // Publish deferred findings with the completed walk's coverage.
            return scan.publish(coverage.counts());
        } catch (ScanPostProcessor.InputException invalid) {
            throw invalid;
        } catch (IOException | RuntimeException | StackOverflowError failure) {
            // Parser messages can quote scanned content.
            throw new IOException("Cannot resolve findings: detection failed", failure);
        }
    }
}
