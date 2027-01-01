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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import land.oras.Index;
import land.oras.ManifestDescriptor;
import land.oras.Platform;
import land.oras.utils.Const;

/** Chooses one image manifest from an image index, following nested indexes. */
final class ManifestSelector {
    @Nonnull
    private static final Pattern DIGEST =
            Pattern.compile("sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128}");

    private ManifestSelector() {}

    /** Follow nested indexes to the digest of one image manifest. */
    @Nonnull
    static String resolve(
            @Nonnull ManifestDescriptor selected, @Nonnull Function<String, Index> readIndex)
            throws IOException {
        return resolve(selected, readIndex, new HashSet<>());
    }

    /**
     * As {@link #resolve(ManifestDescriptor, Function)}, adding the digest of every index followed
     * and of the chosen manifest to {@code seen}.
     */
    @Nonnull
    static String resolve(
            @Nonnull ManifestDescriptor selected,
            @Nonnull Function<String, Index> readIndex,
            @Nonnull Set<String> seen)
            throws IOException {
        // Check each digest before fetching it, including on a cycle back to the first index.
        while (isIndex(selected.getMediaType())) {
            String digest = digest(selected.getDigest());
            if (!seen.add(digest)) {
                throw new IOException("Cycle in OCI image index");
            }
            selected = select(readIndex.apply(digest));
        }

        // An index can also contain artifacts that have no image filesystem.
        if (!isImageManifest(selected.getMediaType())) {
            throw new IOException(
                    "Expected an OCI or Docker image manifest: " + selected.getMediaType());
        }
        String manifest = digest(selected.getDigest());
        seen.add(manifest);
        return manifest;
    }

    /** A sole manifest, or else the unique Linux manifest for the host CPU. */
    @Nonnull
    static ManifestDescriptor select(@Nonnull Index index) throws IOException {
        // A single manifest needs no platform selection.
        List<ManifestDescriptor> manifests = index.getManifests();
        if (manifests.size() == 1) {
            return manifests.getFirst();
        }

        // Match CPU variants too, but never silently choose the first of several matches.
        String arch = hostArchitecture();
        List<ManifestDescriptor> matches =
                index.filter(
                        Platform.of("linux", arch),
                        (candidate, host) ->
                                candidate.os().equals(host.os())
                                        && candidate.architecture().equals(host.architecture()));
        if (matches.size() != 1) {
            throw new IOException(
                    "Image index has no unique linux/"
                            + arch
                            + " manifest. Select an image by digest.");
        }

        return matches.getFirst();
    }

    private static boolean isIndex(@Nullable String mediaType) {
        return Const.DEFAULT_INDEX_MEDIA_TYPE.equals(mediaType)
                || Const.DOCKER_INDEX_MEDIA_TYPE.equals(mediaType);
    }

    private static boolean isImageManifest(@Nullable String mediaType) {
        return Const.DEFAULT_MANIFEST_MEDIA_TYPE.equals(mediaType)
                || Const.DOCKER_MANIFEST_MEDIA_TYPE.equals(mediaType);
    }

    /** A supported content digest, validated before it is used to address a blob. */
    @Nonnull
    static String digest(@Nullable String value) throws IOException {
        if (value == null || !DIGEST.matcher(value).matches()) {
            throw new IOException("Invalid or unsupported image descriptor digest");
        }
        return value;
    }

    @Nonnull
    private static String hostArchitecture() {
        // OCI platforms use Go architecture names.
        return switch (System.getProperty("os.arch")) {
            case "aarch64" -> "arm64";
            case "x86_64" -> "amd64";
            default -> System.getProperty("os.arch");
        };
    }
}
