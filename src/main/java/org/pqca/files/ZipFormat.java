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
package org.pqca.files;

import jakarta.annotation.Nonnull;

/** Recognizes ZIP-based archives such as JAR and APK files by their first bytes. */
public final class ZipFormat {
    /** How many leading bytes {@link #matches} needs. */
    public static final int SIGNATURE_LENGTH = 4;

    private ZipFormat() {}

    /** Whether the content starts with a local file header, or is an empty archive. */
    public static boolean matches(@Nonnull byte[] head) {
        return head.length >= SIGNATURE_LENGTH
                && head[0] == 'P'
                && head[1] == 'K'
                && (head[2] == 3 && head[3] == 4 || head[2] == 5 && head[3] == 6);
    }
}
