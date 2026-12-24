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
package org.pqca.scan.file.detect.postprocess;

import com.ibm.mapper.model.Key;
import jakarta.annotation.Nonnull;
import java.util.HashMap;
import java.util.Optional;
import org.pqca.scan.file.detect.ScanContext;
import org.pqca.scan.file.detect.ScanPostProcessor;

/** Links an OpenPGP issuer claim only when it identifies a single scanned key component. */
public final class OpenPgpSignerResolver implements ScanPostProcessor {
    @Override
    public void process(@Nonnull ScanContext context) {
        if (context.openPgpSignatures().isEmpty()) {
            return;
        }

        // A 64-bit key ID can collide even when both full fingerprints are unique.
        var index = new HashMap<String, Optional<Key>>();
        for (var key : context.openPgpKeys()) {
            index.merge(key.fingerprint(), Optional.of(key.key()), (a, b) -> Optional.empty());
            index.merge(key.keyId(), Optional.of(key.key()), (a, b) -> Optional.empty());
        }

        // Never retry an unmatched fingerprint with just its short identifier.
        for (var signature : context.openPgpSignatures()) {
            index.getOrDefault(signature.signerIdentifier(), Optional.empty())
                    .ifPresent(signature::link);
        }
    }
}
