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
package org.pqca.scan.file.directory;

import com.ibm.mapper.model.INode;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.util.List;
import java.util.function.Consumer;
import org.pqca.files.DirectoryTree;
import org.pqca.files.IgnorePatterns;
import org.pqca.files.PathFilter;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.ScanOptions;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.pqca.scan.file.FileScanOptions;
import org.pqca.scan.file.detect.FileAnalyzer;
import org.pqca.scan.file.detect.material.TrustStoreLocations;

public final class DirectoryScanner implements ScannerPlugin {
    @Nonnull private final FileScanOptions files = new FileScanOptions();

    @Override
    @Nonnull
    public String commandName() {
        return "dir";
    }

    @Override
    @Nonnull
    public String description() {
        return "Scan files under a local directory.";
    }

    @Override
    @Nonnull
    public String targetPlaceholder() {
        return "DIRECTORY";
    }

    @Override
    public void configure(@Nonnull ScanOptions options) {
        files.configure(options);
    }

    @Override
    @Nonnull
    public ScanMetadata scan(@Nonnull ScanRequest request, @Nonnull Consumer<List<INode>> findings)
            throws IOException {
        // Keep the ignore file itself out of the scan.
        final DirectoryTree directory =
                request.targetDirectory(PathFilter.ALL.withoutFile(IgnorePatterns.FILE_NAME));

        // Resolve trust store paths against the same directory used for scanning.
        return FileAnalyzer.analyze(
                directory,
                files.confidence(),
                files.ccadb(),
                new TrustStoreLocations(files.trustStores(), directory.root()),
                findings);
    }
}
