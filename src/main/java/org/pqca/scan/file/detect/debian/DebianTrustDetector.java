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
package org.pqca.scan.file.detect.debian;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.nio.file.Path;
import org.pqca.scan.file.detect.ArchivePaths;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.TrustAnchorContext;

/** Reports Debian's locally installed and explicitly enabled packaged CA certificates. */
public final class DebianTrustDetector implements Detector<TrustAnchorContext> {
    private static final String LOCAL_DIRECTORY = "usr/local/share/ca-certificates/";

    @Nullable private final Path directoryRoot;

    /** Image scans use only paths within the image and pass {@code null} as the root. */
    public DebianTrustDetector(@Nullable Path directoryRoot) {
        this.directoryRoot = directoryRoot;
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull TrustAnchorContext context) {
        // Packaged certificates must be enabled in the system selection file.
        if (file.path().equals("etc/ca-certificates.conf")) {
            detectEnabledCertificates(file, context);
        }

        // Local .crt files are enabled implicitly. Keep the path relative to the scan root.
        if (file.path().endsWith(".crt")
                && !ArchivePaths.isArchiveEntry(file.path())
                && inLocalDirectory(file.path())) {
            context.addTrustAnchor(file.path(), FindingLocation.wholeFile());
        }
    }

    private boolean inLocalDirectory(@Nonnull String path) {
        // A directory scan can start inside the local store or above it.
        return path.startsWith(LOCAL_DIRECTORY)
                || (directoryRoot != null
                        && directoryRoot.resolve(path).startsWith("/" + LOCAL_DIRECTORY));
    }

    private static void detectEnabledCertificates(
            @Nonnull FileContent file, @Nonnull TrustAnchorContext context) {
        // Only enabled entries under the shared CA directory qualify.
        var lines = file.lines();
        for (int index = 0; index < lines.size(); index++) {
            String name = lines.get(index).strip();
            if (name.endsWith(".crt")
                    && !name.startsWith("#")
                    && !name.startsWith("!")
                    && !name.startsWith("trust-source/")) {
                context.addTrustAnchor(
                        ArchivePaths.escape("usr/share/ca-certificates/" + name),
                        FindingLocation.line(index + 1));
            }
        }
    }
}
