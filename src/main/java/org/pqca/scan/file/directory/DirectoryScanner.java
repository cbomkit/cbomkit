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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import org.pqca.files.DirectoryTree;
import org.pqca.files.ScanFile;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.ScanOptions;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.pqca.scan.file.FileDetectors;
import org.pqca.scan.file.FileScanOptions;
import org.pqca.scan.file.ScanCoverage;
import org.pqca.scan.file.ScanCoverage.Target;
import org.pqca.scan.file.detect.FileAnalyzer;
import org.pqca.scan.file.oci.OciLayoutSignatures;

public final class DirectoryScanner implements ScannerPlugin {
    @Nonnull
    private static final Pattern LAYOUT_FILE =
            Pattern.compile("(?:^|/)(?:oci-layout|index\\.json|blobs/sha(?:256|512)/[0-9a-f]+)\\z");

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
        // Use the same root and coverage counts for traversal and file analysis.
        var target = request.resolveLocalDirectory();
        var coverage = new ScanCoverage(Target.DIRECTORY, request.onSkip(), files.maxFileSize());
        var policy = new DirectoryScanPolicy(target, coverage);
        var directory = new DirectoryTree(target.root(), policy);
        var analyzer = FileDetectors.forDirectory(files, target.root(), coverage, findings);

        // Note the files of any OCI layout, so its signatures can be read as a whole.
        var layoutFiles = new LinkedHashMap<String, ScanFile>();
        directory.forEach(file -> {
            if (LAYOUT_FILE.matcher(file.path()).find()) {
                layoutFiles.put(file.path(), file);
            }
            analyzer.visit(file);
        });
        scanSignatures(layoutFiles, analyzer);

        // Finish only after every included file has been visited.
        return analyzer.finish();
    }

    /** A directory holds a layout when it has both marker files, at the root or below it. */
    private static void scanSignatures(
            @Nonnull Map<String, ScanFile> layoutFiles, @Nonnull FileAnalyzer analyzer)
            throws IOException {
        for (String path : layoutFiles.keySet()) {
            if (!path.equals("oci-layout") && !path.endsWith("/oci-layout")) {
                continue;
            }
            String prefix = path.substring(0, path.length() - "oci-layout".length());
            OciLayoutSignatures.scan(
                    relative -> Optional.ofNullable(layoutFiles.get(prefix + relative)),
                    prefix,
                    analyzer,
                    null);
        }
    }
}
