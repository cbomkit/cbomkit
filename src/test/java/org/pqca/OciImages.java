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
package org.pqca;

import java.io.ByteArrayOutputStream;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Map;
import java.util.zip.GZIPOutputStream;
import land.oras.Config;
import land.oras.Layer;
import land.oras.LayoutRef;
import land.oras.Manifest;
import land.oras.OCILayout;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;

/** Write a local OCI layout with a plain base layer and gzip-compressed upper layers. */
final class OciImages {
    private OciImages() {}

    @SafeVarargs
    static OCILayout write(Path path, Map<String, byte[]>... filesByLayer) throws Exception {
        // Build the layout in layer order, from the base to the final overlay.
        OCILayout layout = OCILayout.Builder.builder().defaults(path).build();
        LayoutRef ref = LayoutRef.of(layout).withTag("v1");
        var layers = new ArrayList<Layer>();
        var diffIds = new ArrayList<String>();
        for (var files : filesByLayer) {
            // Record the digest of the uncompressed tar for the image configuration.
            byte[] bytes = tar(files);
            diffIds.add(hash(bytes));
            String mediaType = "application/vnd.oci.image.layer.v1.tar";

            // Compress upper layers so a single image exercises both encodings.
            if (!layers.isEmpty()) {
                var compressed = new ByteArrayOutputStream();
                try (var gzip = new GZIPOutputStream(compressed)) {
                    gzip.write(bytes);
                }
                bytes = compressed.toByteArray();
                mediaType += "+gzip";
            }

            layers.add(
                    layout.pushBlob(ref.withDigest(hash(bytes)), bytes).withMediaType(mediaType));
        }

        // Publish the configuration and the ordered layer descriptors together.
        byte[] config =
                ScanReports.JSON.writeValueAsBytes(
                        Map.of(
                                "architecture",
                                "amd64",
                                "os",
                                "linux",
                                "rootfs",
                                Map.of("type", "layers", "diff_ids", diffIds)));

        Config descriptor =
                Config.fromBlob(
                        "application/vnd.oci.image.config.v1+json",
                        layout.pushBlob(ref.withDigest(hash(config)), config));
        layout.pushManifest(ref, Manifest.empty().withConfig(descriptor).withLayers(layers));
        return layout;
    }

    private static String hash(byte[] bytes) throws Exception {
        return "sha256:"
                + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static byte[] tar(Map<String, byte[]> files) throws Exception {
        // Preserve each archive path and payload exactly as supplied by the test.
        var bytes = new ByteArrayOutputStream();
        try (var tar = new TarArchiveOutputStream(bytes)) {
            for (var file : files.entrySet()) {
                var member = new TarArchiveEntry(file.getKey());
                member.setSize(file.getValue().length);
                tar.putArchiveEntry(member);
                tar.write(file.getValue());
                tar.closeArchiveEntry();
            }
        }

        return bytes.toByteArray();
    }
}
