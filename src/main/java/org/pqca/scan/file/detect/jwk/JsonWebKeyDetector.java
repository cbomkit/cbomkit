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
package org.pqca.scan.file.detect.jwk;

import jakarta.annotation.Nonnull;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.InlineMaterialContext;

/** Recognizes JSON Web Keys and JWK Sets in text, including their {@code x5c} certificates. */
public final class JsonWebKeyDetector implements Detector<InlineMaterialContext> {
    @Override
    public void detect(@Nonnull FileContent file, @Nonnull InlineMaterialContext context) {
        // Every key names its type, so skip text without a kty member before parsing JSON.
        if (file.text().orElse("").contains("\"kty\"")) {
            JsonWebKeyParser.parse(file, context);
        }
    }
}
