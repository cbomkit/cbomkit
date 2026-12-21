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
package org.pqca.scan.directory;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.cyclonedx.model.Bom;
import org.pqca.detect.FileAnalyzer;
import org.pqca.detect.keys.TrustStoreLocations;
import org.pqca.files.DirectoryTree;
import org.pqca.files.IgnorePatterns;
import org.pqca.files.PathFilter;
import org.pqca.scan.FileScanOptions;
import org.pqca.scan.ScanOptions;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;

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
    public String targetLabel() {
        return "DIRECTORY";
    }

    @Override
    public void configure(@Nonnull ScanOptions options) {
        files.configure(options);
    }

    @Override
    @Nonnull
    public Bom scan(@Nonnull ScanRequest request) throws IOException {
        // Combine the caller's exclusions with the files reserved by the scanner.
        Path root = request.targetDirectory();
        PathFilter filter =
                request.ignoreIn(root)
                        .appliedTo(
                                excludingReport(root, request.output())
                                        .withoutFile(IgnorePatterns.FILE_NAME));

        // Resolve trust store paths against the same directory used for scanning.
        return FileAnalyzer.analyze(
                new DirectoryTree(root, filter),
                request.phase(),
                request.specVersion(),
                files.confidence(),
                files.ccadb(),
                new TrustStoreLocations(files.trustStores(), root));
    }

    @Nonnull
    private static PathFilter excludingReport(@Nonnull Path root, @Nonnull Path output)
            throws IOException {
        // A report written into the target must not be scanned. Use the physical parent so paths
        // reached through a symlinked working directory compare equally.
        @Nullable Path parent = output.getParent();
        Path report =
                parent != null && Files.isDirectory(parent)
                        ? parent.toRealPath().resolve(output.getFileName())
                        : output;
        if (!report.startsWith(root)) {
            return PathFilter.ALL;
        }

        // Compare the report using the tree's slash-separated relative paths.
        String path =
                root.relativize(report)
                        .toString()
                        .replace(report.getFileSystem().getSeparator(), "/");
        return PathFilter.ALL.withoutFile(path);
    }
}
