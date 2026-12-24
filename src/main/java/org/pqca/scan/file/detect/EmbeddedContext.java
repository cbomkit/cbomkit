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
import java.io.IOException;

/** Reports decoded values for analysis by the scanner's embedded detectors. */
@FunctionalInterface
public interface EmbeddedContext {
    /**
     * @param decoded the contents of one decoded field
     * @param location the field in the original file, used as evidence for all material found in it
     */
    void detectEmbedded(@Nonnull byte[] decoded, @Nonnull FindingLocation location)
            throws IOException;
}
