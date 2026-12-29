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
package org.pqca.scan.file.detect;

import jakarta.annotation.Nonnull;
import java.util.regex.Pattern;

/**
 * Locations of files inside archives. {@code !/} only ever marks an archive boundary, because the
 * same characters in a real directory name are written as {@code %21/}.
 */
public final class ArchivePaths {
    @Nonnull private static final String SEPARATOR = "!/";

    // A percent sign that would otherwise read as the start of an escaped boundary.
    @Nonnull private static final Pattern AMBIGUOUS = Pattern.compile("%(?=(?:25)*21/)");

    private ArchivePaths() {}

    /** The location of a path that does not cross an archive boundary. */
    @Nonnull
    public static String escape(@Nonnull String path) {
        return AMBIGUOUS.matcher(path).replaceAll("%25").replace(SEPARATOR, "%21/");
    }

    /** The location of an entry, given the archive's location and the entry's name. */
    @Nonnull
    public static String entry(@Nonnull String archive, @Nonnull String name) {
        return archive + SEPARATOR + escape(name);
    }

    public static boolean isArchiveEntry(@Nonnull String location) {
        return location.contains(SEPARATOR);
    }
}
