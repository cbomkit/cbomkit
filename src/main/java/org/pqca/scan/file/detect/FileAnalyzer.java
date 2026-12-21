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

/**
 * Streams findings from one file tree. Create a visitor for each scan and call {@link #finish()}
 * once after the walk succeeds.
 */
public final class FileAnalyzer implements FileTree.Visitor {
    @Nonnull private final List<Detector> detectors;
    @Nonnull private final List<Resolver> resolvers;
    @Nonnull private final ScanContext scan;

    /**
     * @param detectors visitors for individual files
     * @param resolvers visitors for the completed scan, in dependency order
     * @param output receives batches of nodes as they become available
     */
    public FileAnalyzer(
            @Nonnull List<Detector> detectors,
            @Nonnull List<Resolver> resolvers,
            @Nonnull Consumer<List<INode>> output) {
        this.detectors = List.copyOf(detectors);
        this.resolvers = List.copyOf(resolvers);
        this.scan = new ScanContext(output);
    }

    @Override
    public void visit(@Nonnull ScanFile file) throws IOException {
        // Read once for all detectors, skipping empty and oversized files.
        Optional<FileContent> content = FileContent.read(file);
        if (content.isPresent()) {
            analyze(content.get());
        }
    }

    /** Evaluate one in-memory input and pass its contributions to the scan. */
    @Nonnull
    public FileContext analyze(@Nonnull FileContent file) throws IOException {
        // Let all applicable detectors contribute before evaluating overlaps.
        var context = new FileContext(file);
        detect(detectors, context);

        // The scan retains only discoveries needed by its resolvers.
        scan.accept(context);
        return context;
    }

    /** Apply the same selection and precedence rules to files and embedded content. */
    public static void detect(@Nonnull List<Detector> detectors, @Nonnull FileContext context)
            throws IOException {
        for (Detector detector : detectors) {
            if (context.fileClaimed()) {
                break;
            }
            if (detector.supports(context)) {
                detector.detect(context);
            }
        }
    }

    /** Resolve cross-file relationships before publishing any deferred findings. */
    @Nonnull
    public ScanMetadata finish() throws IOException {
        for (Resolver resolver : resolvers) {
            resolver.resolve(scan);
        }
        return scan.publish();
    }
}
