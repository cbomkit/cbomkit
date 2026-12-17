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

import org.pqca.detect.FileAnalyzer;
import org.pqca.detect.keys.TrustStoreLocations;
import org.pqca.files.DirectoryTree;
import org.pqca.files.IgnorePatterns;
import org.pqca.files.PathFilter;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.cyclonedx.model.Bom;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

public final class DirectoryScanner implements ScannerPlugin {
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
    public boolean acceptsPhase() {
        return true;
    }

    @Override
    public boolean reportsCredentials() {
        return true;
    }

    @Override
    public boolean reportsCertificates() {
        return true;
    }

    @Override
    @Nonnull
    public Bom scan(@Nonnull ScanRequest request) throws IOException {
        Path root = request.targetDirectory();
        PathFilter reports = excludingReport(root, request.output());
        Path input = request.inputBom();
        if (input != null && input.startsWith(root)) {
            reports = reports.withoutFile(root.relativize(input).toString().replace(input.getFileSystem().getSeparator(), "/"));
        }
        PathFilter filter =
                request.ignoreIn(root)
                        .appliedTo(
                                reports.withoutFile(IgnorePatterns.FILE_NAME));
        return FileAnalyzer.analyze(
                request.observeJars(new DirectoryTree(root, filter)),
                request.phase(),
                request.specVersion(),
                request.confidence(),
                request.ccadb(),
                new TrustStoreLocations(request.trustStores(), root));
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
        String path = root.relativize(report).toString().replace(report.getFileSystem().getSeparator(), "/");
        return PathFilter.ALL.withoutFile(path);
    }
}
