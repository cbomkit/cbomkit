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
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import land.oras.Index;
import land.oras.ManifestDescriptor;
import land.oras.utils.Const;

/** Chooses one image manifest from an image index, following nested indexes. */
final class ManifestSelector {
    @Nonnull
    private static final Pattern DIGEST =
            Pattern.compile("sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128}");

    @FunctionalInterface
    interface IndexReader {
        /** Reads the image index with the given digest. */
        @Nonnull
        Index read(@Nonnull String digest) throws IOException;
    }

    @Nonnull private final Set<String> seen = new HashSet<>();

    /** The image manifest an index resolves to, reading nested indexes on the way. */
    @Nonnull
    ManifestDescriptor resolve(@Nonnull ManifestDescriptor selected, @Nonnull IndexReader reader)
            throws IOException {
        while (isIndex(selected.getMediaType())) {
            selected = select(reader.read(next(selected)));
        }

        return selected;
    }

    /** The digest of a descriptor to read next. Fails on a cycle of nested indexes. */
    @Nonnull
    String next(@Nonnull ManifestDescriptor selected) throws IOException {
        String digest = digest(selected.getDigest());
        if (!seen.add(digest)) {
            throw new IOException("Cycle in OCI image index");
        }

        return digest;
    }

    /** The manifest a tag or digest names, from a layout's top-level index. */
    @Nonnull
    static ManifestDescriptor tagged(@Nonnull Index index, @Nonnull String selector)
            throws IOException {
        for (ManifestDescriptor manifest : index.getManifests()) {
            @Nullable Map<String, String> annotations = manifest.getAnnotations();
            if (selector.equals(manifest.getDigest())
                    || annotations != null
                            && selector.equals(annotations.get(Const.ANNOTATION_REF))) {
                return manifest;
            }
        }

        throw new IOException("Unknown OCI layout tag or digest: " + selector);
    }

    /** A sole manifest, or else the unique Linux manifest for the host CPU. */
    @Nonnull
    static ManifestDescriptor select(@Nonnull Index index) throws IOException {
        // A single manifest needs no platform selection.
        List<ManifestDescriptor> manifests = index.getManifests();
        if (manifests.size() == 1) {
            return manifests.getFirst();
        }

        // For a multi-platform index, require exactly one Linux image for this host.
        String arch = hostArchitecture();
        List<ManifestDescriptor> matches =
                manifests.stream()
                        .filter(m ->
                                m.getPlatformOrNull() != null
                                        && "linux".equals(m.getPlatform().os())
                                        && arch.equals(m.getPlatform().architecture()))
                        .toList();
        if (matches.size() != 1) {
            throw new IOException(
                    "Image index has no unique linux/"
                            + arch
                            + " manifest. Select an image by digest.");
        }

        return matches.getFirst();
    }

    static boolean isIndex(@Nullable String mediaType) {
        return Const.DEFAULT_INDEX_MEDIA_TYPE.equals(mediaType)
                || Const.DOCKER_INDEX_MEDIA_TYPE.equals(mediaType);
    }

    static boolean isImageManifest(@Nullable String mediaType) {
        return Const.DEFAULT_MANIFEST_MEDIA_TYPE.equals(mediaType)
                || Const.DOCKER_MANIFEST_MEDIA_TYPE.equals(mediaType);
    }

    /** A supported content digest, validated before it is used to address a blob. */
    @Nonnull
    static String digest(@Nullable String value) throws IOException {
        return Optional.ofNullable(value)
                .filter(digest -> DIGEST.matcher(digest).matches())
                .orElseThrow(
                        () -> new IOException("Invalid or unsupported image descriptor digest"));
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
