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

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.List;
import java.util.function.Predicate;
import org.pqca.files.DirectoryTree;
import org.pqca.files.ExcludedFile;
import org.pqca.files.FileErrors;
import org.pqca.files.PathFilter;
import org.pqca.files.ignore.IgnorePatterns;
import org.pqca.scan.ScanRequest.LocalDirectory;
import org.pqca.scan.file.ScanCoverage;
import org.pqca.scan.file.ScanCoverage.Reason;

/** Apply directory scan exclusions and account for entries that never reach the detectors. */
record DirectoryScanPolicy(
        @Nonnull Path root,
        @Nonnull IgnorePatterns patterns,
        @Nonnull Predicate<String> inputs,
        @Nonnull List<ExcludedFile> excluded,
        @Nonnull ScanCoverage coverage)
        implements DirectoryTree.TraversalPolicy {
    DirectoryScanPolicy(@Nonnull LocalDirectory target, @Nonnull ScanCoverage coverage)
            throws IOException {
        this(
                target.root(),
                target.patterns(),
                target.excludeScanFiles(PathFilter.ALL).files(),
                ExcludedFile.existing(target.excludedFiles()),
                coverage);
    }

    @Override
    public boolean enter(@Nonnull String path) {
        // Count an excluded subtree once, regardless of its contents.
        if (!patterns.ignoresDirectory(path)) return true;
        coverage.pruned();
        return false;
    }

    @Override
    public boolean include(
            @Nonnull String path, @Nonnull Path file, @Nonnull BasicFileAttributes attrs) {
        // Apply exclusions before counting routine skips.
        if (ignored(path)) return false;
        if (!attrs.isRegularFile()) {
            coverage.skip(path, attrs.isSymbolicLink() ? Reason.SYMLINK : Reason.SPECIAL);
            return false;
        }

        // Only regular files can alias the report or the root ignore file.
        for (var exclusion : excluded) {
            if (exclusion.matches(root, file, attrs.fileKey())) {
                coverage.excludedScanFile();
                return false;
            }
        }
        return true;
    }

    private boolean ignored(@Nonnull String path) {
        // Only user exclusions warrant a hint about changing ignore patterns.
        if (patterns.ignoresFile(path)) {
            coverage.ignoredByPattern();
            return true;
        }

        // The input filter excludes the report and ignore file by their exact paths.
        if (!inputs.test(path)) {
            coverage.excludedScanFile();
            return true;
        }
        return false;
    }

    @Override
    public void failed(@Nonnull String path, @Nonnull Path file, @Nonnull IOException error)
            throws IOException {
        // A directory can fail to open before the walk asks whether to enter it.
        if (!enter(path)) return;
        if (path.isEmpty() || Files.isDirectory(file, LinkOption.NOFOLLOW_LINKS)) {
            listingFailed(path, error);
            return;
        }

        // A file-only pattern cannot exclude an entry whose type is unknown.
        if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) && ignored(path)) return;
        coverage.unreadableFile(path, error);
    }

    @Override
    public void listingFailed(@Nonnull String path, @Nonnull IOException error) throws IOException {
        // Keep files examined before a failed listing, unless it was the scan root.
        if (path.isEmpty()) throw FileErrors.readFailure(".", error);
        coverage.unreadableDirectory(path, error);
    }
}
