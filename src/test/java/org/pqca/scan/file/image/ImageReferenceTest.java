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

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import land.oras.Index;
import land.oras.ManifestDescriptor;
import land.oras.Platform;
import land.oras.utils.Const;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.scan.file.image.ImageReference.Layout;
import org.pqca.scan.file.image.ImageReference.Remote;

class ImageReferenceTest {
    @TempDir Path temp;

    @Test
    void aDirectoryIsALayoutAndAQualifiedDirectoryKeepsItsSelector() throws Exception {
        // A selector belongs to the layout even on systems that disallow colons in paths.
        Path layout = Files.createDirectory(temp.resolve("layout"));
        String digest = "sha256:" + "a".repeat(64);
        assertEquals(new Layout(layout, null), ImageReference.parse(layout.toString()));
        assertEquals(new Layout(layout, "v1"), ImageReference.parse(layout + ":v1"));
        assertEquals(new Layout(layout, digest), ImageReference.parse(layout + "@" + digest));

        // A literal directory wins over an apparent selector.
        Path literal = Files.createDirectory(temp.resolve("layout@data"));
        assertEquals(new Layout(literal, null), ImageReference.parse(literal.toString()));
    }

    @Test
    void aMissingLocalPathFailsInsteadOfQueryingARegistry() {
        assertThrows(IOException.class, () -> ImageReference.parse("./missing"));
        assertThrows(
                IOException.class, () -> ImageReference.parse(temp.resolve("missing").toString()));
    }

    @Test
    void onlyPlainHttpIsInsecure() throws Exception {
        assertFalse(((Remote) ImageReference.parse("nginx:1.27")).insecure());
        assertFalse(((Remote) ImageReference.parse("https://example.org/app:1")).insecure());

        Remote http = (Remote) ImageReference.parse("http://127.0.0.1:5000/app:1");
        assertTrue(http.insecure());
        assertEquals("127.0.0.1:5000", http.ref().getRegistry());
    }

    @Test
    void selectsASoleManifestOrOneLinuxHostMatchAcrossVariants() throws Exception {
        // Only a multi-platform index needs an explicit match.
        var plain =
                ManifestDescriptor.of(
                        Const.DEFAULT_MANIFEST_MEDIA_TYPE, "sha256:" + "a".repeat(64), 1);
        var windows = plain.withPlatform(Platform.windowsAmd64());
        assertSame(plain, ManifestSelector.select(Index.fromManifests(List.of(plain))));
        assertThrows(
                IOException.class,
                () -> ManifestSelector.select(Index.fromManifests(List.of(plain, windows))));

        // A CPU variant can match the host, but two variants are ambiguous.
        String arch =
                switch (System.getProperty("os.arch")) {
                    case "aarch64" -> "arm64";
                    case "x86_64" -> "amd64";
                    default -> System.getProperty("os.arch");
                };
        var variant = plain.withPlatform(Platform.of("linux", arch, "v8"));
        var other =
                ManifestDescriptor.of(
                                Const.DOCKER_MANIFEST_MEDIA_TYPE, "sha256:" + "b".repeat(64), 1)
                        .withPlatform(Platform.of("linux", arch));
        assertSame(
                variant, ManifestSelector.select(Index.fromManifests(List.of(windows, variant))));
        assertThrows(
                IOException.class,
                () -> ManifestSelector.select(Index.fromManifests(List.of(variant, other))));
    }

    @Test
    void rejectsUnsupportedDigestsAndIndexCycles() {
        // Reject unsupported digest formats before following any index links.
        assertThrows(IOException.class, () -> ManifestSelector.digest("md5:abc"));
        assertThrows(IOException.class, () -> ManifestSelector.digest(null));

        // Build an index that points back to its own descriptor.
        String digest = "sha256:" + "b".repeat(64);
        ManifestDescriptor nested =
                ManifestDescriptor.of(Const.DEFAULT_INDEX_MEDIA_TYPE, digest, 1);
        Index loop = Index.fromManifests(List.of(nested));

        // Expect the repeated digest to stop traversal.
        IOException cycle =
                assertThrows(
                        IOException.class, () -> ManifestSelector.resolve(nested, unused -> loop));
        assertEquals("Cycle in OCI image index", cycle.getMessage());
    }
}
