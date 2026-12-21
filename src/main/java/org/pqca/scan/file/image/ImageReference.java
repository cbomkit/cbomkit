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
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import land.oras.ContainerRef;
import land.oras.LayoutRef;

/** What an image target names: a local OCI layout or a registry image. */
sealed interface ImageReference {
    @Nonnull Pattern REGISTRY_SCHEME = Pattern.compile("^(https?)://");

    /**
     * An OCI layout directory.
     *
     * @param selector the tag or digest after {@code :} or {@code @}, or {@code null} for the
     *     layout's sole or platform-matching image
     */
    record Layout(@Nonnull Path folder, @Nullable String selector) implements ImageReference {}

    /**
     * A registry image.
     *
     * @param insecure whether the target named plain {@code http://}, which never uses credentials
     */
    record Remote(@Nonnull ContainerRef ref, boolean insecure) implements ImageReference {}

    @Nonnull
    static ImageReference parse(@Nonnull String target) throws IOException {
        // An explicit HTTP or HTTPS scheme always selects a registry.
        Matcher scheme = REGISTRY_SCHEME.matcher(target);
        if (scheme.find()) {
            return new Remote(
                    ContainerRef.parse(target.substring(scheme.end())),
                    scheme.group(1).equals("http"));
        }

        // A directory, optionally qualified by tag or digest, names an on-disk OCI layout.
        try {
            Path folder = Path.of(target);
            if (Files.isDirectory(folder)) {
                return new Layout(folder, null);
            }

            LayoutRef local = LayoutRef.parse(target);
            if (Files.isDirectory(local.getFolder())) {
                return new Layout(local.getFolder(), local.getTag());
            }
        } catch (InvalidPathException ignored) {
            // A registry with a port can be an invalid host filesystem path.
        }

        // Keep missing local paths from falling through to a registry lookup.
        if (target.startsWith("/") || target.startsWith("./") || target.startsWith("../")) {
            throw new IOException("OCI layout directory does not exist: " + target);
        }

        return new Remote(ContainerRef.parse(target), false);
    }
}
