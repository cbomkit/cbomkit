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
package org.pqca.scan.file.detect.pkcs7;

import static org.pqca.CliLogger.LOG;

import jakarta.annotation.Nonnull;
import org.pqca.CliLogger;

/** One CMS block or PE image shares these counters, including unreadable entries. */
final class CmsLimits {
    private static final int MAX_ENTRIES = 256;

    @Nonnull private final String path;
    private int signers;
    private int unsignedAttributes;
    private int timestampValues;
    private int nestedValues;

    CmsLimits(@Nonnull String path) {
        this.path = path;
    }

    boolean nextSigner() {
        return allow(++signers, "CMS signer entries");
    }

    boolean nextAttribute() {
        return allow(++unsignedAttributes, "CMS unsigned attributes");
    }

    boolean nextTimestamp() {
        return allow(++timestampValues, "CMS signature time-stamp values");
    }

    boolean nextNestedSignature() {
        return allow(++nestedValues, "nested Authenticode signature values");
    }

    private boolean allow(int count, @Nonnull String kind) {
        // Warn once even if several signers exceed the same limit.
        if (count == MAX_ENTRIES + 1) {
            LOG.warn(
                    "{}: reading only the first {} {}.", CliLogger.escape(path), MAX_ENTRIES, kind);
        }
        return count <= MAX_ENTRIES;
    }
}
