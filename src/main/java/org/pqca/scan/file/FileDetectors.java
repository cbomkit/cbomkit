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
package org.pqca.scan.file;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.nio.file.Path;
import java.util.List;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.config.OpenSslConfigDetector;
import org.pqca.scan.file.detect.credentials.CredentialDetector;
import org.pqca.scan.file.detect.material.MaterialDetector;
import org.pqca.scan.file.detect.material.TrustStoreLocations;

/** Creates a fresh, ordered set of detectors for each directory or image scan. */
public final class FileDetectors {
    private FileDetectors() {}

    /**
     * @param directoryRoot the local scan root, or {@code null} for an image filesystem
     */
    @Nonnull
    public static List<Detector> create(
            @Nonnull FileScanOptions options, @Nullable Path directoryRoot) {
        // Resolve trust locations in the target's filesystem.
        var trustStores = new TrustStoreLocations(options.trustStores(), directoryRoot);

        // Claim key material before credentials, and credentials before reporting settings.
        return List.of(
                new MaterialDetector(options.ccadb(), trustStores),
                new CredentialDetector(options.confidence()),
                new OpenSslConfigDetector());
    }
}
