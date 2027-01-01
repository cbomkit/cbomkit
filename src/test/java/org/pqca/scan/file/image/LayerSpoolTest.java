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
package org.pqca.scan.file.image;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.junit.jupiter.api.Test;
import org.pqca.files.ignore.IgnorePatterns;
import org.pqca.scan.file.ScanCoverage;
import org.pqca.scan.file.ScanCoverage.Target;

/** Archives over the file size limit are spooled to disk, within bounds. */
class LayerSpoolTest {
    private static final int SIZE = 5 << 20;

    private static void apply(LayerFilesystem files, String name, byte[] content)
            throws IOException {
        var bytes = new ByteArrayOutputStream();
        try (var tar = new TarArchiveOutputStream(bytes)) {
            var entry = new TarArchiveEntry(name);
            entry.setSize(content.length);
            tar.putArchiveEntry(entry);
            tar.write(content);
            tar.closeArchiveEntry();
        }
        files.apply(
                "application/vnd.oci.image.layer.v1.tar",
                new ByteArrayInputStream(bytes.toByteArray()));
    }

    private static byte[] archive() {
        var content = new byte[SIZE];
        content[0] = 'P';
        content[1] = 'K';
        content[2] = 3;
        content[3] = 4;
        return content;
    }

    private static long spooled(LayerFilesystem files) throws IOException {
        try (var paths = Files.list(files.archive().getParent())) {
            return paths.filter(Files::isRegularFile).count();
        }
    }

    private static List<String> visible(LayerFilesystem files) throws IOException {
        var paths = new ArrayList<String>();
        files.forEach(file -> paths.add(file.path()));
        return paths;
    }

    @Test
    void reclaimsReplacedAndRemovedBodies() throws IOException {
        try (var files = new LayerFilesystem(IgnorePatterns.NONE, new ScanCoverage(Target.IMAGE))) {
            for (int layer = 0; layer < 3; layer++) {
                apply(files, "app.jar", archive());
                assertEquals(1, spooled(files));
            }
            apply(files, ".wh.app.jar", new byte[0]);
            assertEquals(0, spooled(files));
        }
    }

    @Test
    void skipsArchivesBeyondTheStorageLimits() throws IOException {
        try (var files =
                new LayerFilesystem(
                        IgnorePatterns.NONE, new ScanCoverage(Target.IMAGE), SIZE, SIZE)) {
            apply(files, "a.jar", archive());
            apply(files, "b.jar", archive());
            assertEquals(List.of("a.jar"), visible(files));

            apply(files, ".wh.a.jar", new byte[0]);
            apply(files, "b.jar", archive());
            assertEquals(List.of("b.jar"), visible(files));
        }
    }
}
