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
package org.pqca.scan.file.material;

import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import java.util.List;

/** Evidence for material whose role in its container needs a label, e.g. a keystore entry. */
public final class Evidence {
    private Evidence() {}

    /**
     * The same source coordinates with a context label. The report writes it as the occurrence's
     * {@code additionalContext}, e.g. {@code PKCS#10 request} or {@code JWK x5c}.
     */
    @Nonnull
    public static DetectionLocation withContext(
            @Nonnull DetectionLocation location, @Nonnull String context) {
        return new DetectionLocation(
                location.filePath(),
                location.lineNumber(),
                location.offSet(),
                List.of(context),
                location.library());
    }
}
