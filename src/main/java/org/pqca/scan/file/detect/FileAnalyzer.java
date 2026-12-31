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
 * Streams findings from one file tree. Create a visitor for each scan and call {@link #finish()}
 * once after the walk succeeds.
 */
public final class FileAnalyzer implements FileTree.Visitor {
    /** Identifies an invalid input file without including the parser's message. */
    public static final class InputException extends IOException {
        public InputException(@Nonnull String message, @Nonnull Throwable cause) {
            super(message, cause);
        }
    }

    @Nonnull private final DetectorChain detectors;
    @Nonnull private final DetectorChain embeddedDetectors;
    @Nonnull private final List<ScanPostProcessor> postProcessors;
    @Nonnull private final ScanContext scan;

    /**
     * @param detectors detector chain for individual files
     * @param embeddedDetectors material detectors for decoded fields within each file
     * @param postProcessors steps to run after the file walk, in dependency order
     * @param output receives batches of nodes as they become available
     */
    public FileAnalyzer(
            @Nonnull DetectorChain detectors,
            @Nonnull DetectorChain embeddedDetectors,
            @Nonnull List<ScanPostProcessor> postProcessors,
            @Nonnull Consumer<List<INode>> output) {
        this.detectors = detectors;
        this.embeddedDetectors = embeddedDetectors;
        this.postProcessors = List.copyOf(postProcessors);
        this.scan = new ScanContext(output);
    }

    @Override
    public void visit(@Nonnull ScanFile file) throws IOException {
        readAndAnalyze(file, new ScanCoverage(), ReadPolicy.FAIL_FAST);
    }

    public enum ReadPolicy {
        FAIL_FAST,
        DIRECTORY,
        IMAGE
    }

    @Nonnull
    public FileTree.Visitor visitor(@Nonnull ScanCoverage coverage, @Nonnull ReadPolicy policy) {
        return file -> readAndAnalyze(file, coverage, policy);
    }

    private void readAndAnalyze(
            @Nonnull ScanFile file, @Nonnull ScanCoverage coverage, @Nonnull ReadPolicy policy)
            throws IOException {
        // Only directory scans can continue after an included file becomes unreadable.
        Optional<FileContent> content;
        try {
            content = FileContent.read(file, coverage);
        } catch (IOException error) {
            if (policy == ReadPolicy.FAIL_FAST) throw error;
            if (policy == ReadPolicy.IMAGE)
                throw new IOException(file.path() + ": cannot read the extracted file");
            coverage.unreadableFile(file, error);
            return;
        }
        if (content.isEmpty()) return;

        // Count the file only after every applicable detector has finished.
        try {
            analyze(content.get());
        } catch (IOException | RuntimeException | Error failure) {
            // Crafted input can also exhaust the stack.
            throw new IOException(file.path() + ": detection failed");
        }
        coverage.examined();
    }

    /** Evaluate one in-memory input and pass its contributions to the scan. */
    @Nonnull
    public FileContext analyze(@Nonnull FileContent file) throws IOException {
        // Let all applicable detectors contribute before evaluating overlaps.
        var context = new FileContext(file, embeddedDetectors);
        detectors.detect(context);

        // The scan retains only discoveries needed for post-processing.
        scan.accept(context);
        return context;
    }

    /** Run all post-processors before publishing deferred findings. */
    @Nonnull
    public ScanMetadata finish() throws IOException {
        try {
            // Later processors can use findings added by earlier ones.
            for (ScanPostProcessor processor : postProcessors) {
                processor.process(scan);
            }
            return scan.publish();
        } catch (InputException invalid) {
            throw invalid;
        } catch (IOException | RuntimeException | Error failure) {
            // Parser messages can quote scanned content.
            throw new IOException("Cannot resolve findings: detection failed");
        }
    }
}
