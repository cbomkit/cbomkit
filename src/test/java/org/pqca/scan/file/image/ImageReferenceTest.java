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
import land.oras.Index;
import land.oras.ManifestDescriptor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.scan.file.image.ImageReference.Layout;
import org.pqca.scan.file.image.ImageReference.Remote;

class ImageReferenceTest {
    @TempDir Path temp;

    @Test
    void aDirectoryIsALayoutAndAQualifiedDirectoryKeepsItsSelector() throws Exception {
        Path layout = Files.createDirectory(temp.resolve("layout"));
        assertEquals(new Layout(layout, null), ImageReference.parse(layout.toString()));
        assertEquals(new Layout(layout, "v1"), ImageReference.parse(layout + ":v1"));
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
    void selectsTheTaggedManifestOrTheSoleOne() throws Exception {
        // Give the sole manifest both a tag and a digest.
        String digest = "sha256:" + "a".repeat(64);
        Index index =
                Index.fromJson(
                        """
                        {"schemaVersion":2,"manifests":[
                          {"mediaType":"application/vnd.oci.image.manifest.v1+json","size":1,
                           "digest":"%s","annotations":{"org.opencontainers.image.ref.name":"v1"}}]}
                        """
                                .formatted(digest));

        // Check that implicit and explicit selection agree.
        ManifestDescriptor sole = ManifestSelector.select(index);
        assertEquals(digest, sole.getDigest());
        assertEquals(digest, ManifestSelector.tagged(index, "v1").getDigest());
        assertEquals(digest, ManifestSelector.tagged(index, digest).getDigest());
        assertThrows(IOException.class, () -> ManifestSelector.tagged(index, "v2"));
    }

    @Test
    void rejectsUnsupportedDigestsAndIndexCycles() {
        // Reject unsupported digest formats before following any index links.
        assertThrows(IOException.class, () -> ManifestSelector.digest("md5:abc"));
        assertThrows(IOException.class, () -> ManifestSelector.digest(null));

        // Build an index that points back to its own descriptor.
        String digest = "sha256:" + "b".repeat(64);
        ManifestDescriptor nested =
                Index.fromJson(
                                """
                                {"schemaVersion":2,"manifests":[
                                  {"mediaType":"application/vnd.oci.image.index.v1+json","size":1,
                                   "digest":"%s"}]}
                                """
                                        .formatted(digest))
                        .getManifests()
                        .getFirst();

        Index loop =
                Index.fromJson(
                        """
                        {"schemaVersion":2,"manifests":[
                          {"mediaType":"application/vnd.oci.image.index.v1+json","size":1,
                           "digest":"%s"}]}
                        """
                                .formatted(digest));

        // Expect the repeated digest to stop traversal.
        IOException cycle =
                assertThrows(
                        IOException.class,
                        () -> new ManifestSelector().resolve(nested, unused -> loop));
        assertEquals("Cycle in OCI image index", cycle.getMessage());
    }
}
