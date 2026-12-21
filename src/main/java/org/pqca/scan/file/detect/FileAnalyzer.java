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
import com.ibm.output.cyclondx.CBOMOptions;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import org.pqca.files.FileTree;
import org.pqca.files.ScanFile;
import org.pqca.scan.ScanMetadata;

/**
 * Streams findings from one file tree. Create a visitor for each scan and call {@link #finish()}
 * once after the walk succeeds.
 */
public final class FileAnalyzer implements FileTree.Visitor {
    @Nonnull private final List<Detector> detectors;
    @Nonnull private final Consumer<List<INode>> findings;

    /**
     * @param detectors detectors for this scan, in the order they claim lines
     * @param findings receives batches of nodes as they become available
     */
    public FileAnalyzer(
            @Nonnull List<Detector> detectors, @Nonnull Consumer<List<INode>> findings) {
        this.detectors = List.copyOf(detectors);
        this.findings = findings;
    }

    @Override
    public void visit(@Nonnull ScanFile file) throws IOException {
        // Read once for all detectors, skipping empty and oversized files.
        Optional<FileContent> content = FileContent.read(file);
        if (content.isPresent()) {
            detect(content.get());
        }
    }

    private void detect(@Nonnull FileContent file) throws IOException {
        // Share line claims between detectors only for this file.
        Findings local = new Findings();
        for (Detector detector : detectors) {
            detector.detect(file, local);
        }

        // Stream the file's findings before visiting the next file.
        List<INode> nodes = local.nodes();
        if (!nodes.isEmpty()) {
            findings.accept(nodes);
        }
    }

    /** Publishes deferred findings and combines metadata in detector order. */
    @Nonnull
    public ScanMetadata finish() throws IOException {
        // Keep tools in registration order. Later detectors can override a property.
        var properties = new LinkedHashMap<String, String>();
        var tools = new ArrayList<CBOMOptions.Tool>();
        for (Detector detector : detectors) {
            ScanMetadata metadata = detector.finish(findings);
            properties.putAll(metadata.properties());
            tools.addAll(metadata.tools());
        }

        // Capture the combined metadata for the report writer.
        return ScanMetadata.of(properties, tools);
    }
}
