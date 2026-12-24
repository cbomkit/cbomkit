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

import com.ibm.mapper.model.material.DigestMaterial;
import jakarta.annotation.Nonnull;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import org.pqca.scan.file.detect.ScanContext;
import org.pqca.scan.file.detect.ScanPostProcessor;
import org.pqca.scan.file.material.ObservedCmsSignature.SignerRole;

/** Pairs JAR signature files and CMS blocks by name, independently of scan order. */
public final class JarSignatureResolver implements ScanPostProcessor {
    @Nonnull
    private static final Pattern BLOCK =
            Pattern.compile("\\.(?:RSA|DSA|EC)\\z", Pattern.CASE_INSENSITIVE);

    @Override
    public void process(@Nonnull ScanContext context) {
        if (context.jarManifestDigests().isEmpty() || context.cmsSignatures().isEmpty()) {
            return;
        }

        // Two files that differ only in name casing make the match ambiguous.
        var byName = new HashMap<String, List<DigestMaterial>>();
        context.jarManifestDigests()
                .forEach((path, digests) ->
                        byName.merge(baseName(path), digests, (a, b) -> List.of()));

        // Only a whole-file CMS document signer can sign the corresponding .SF file.
        for (var observed : context.cmsSignatures()) {
            var source = observed.signature().getDetectionContext();
            if (observed.role() != SignerRole.DOCUMENT
                    || source.lineNumber() != null
                    || !BLOCK.matcher(source.filePath()).find()) {
                continue;
            }
            var digests = byName.getOrDefault(baseName(source.filePath()), List.of());
            digests.forEach(observed.signature()::addDigest);
        }
    }

    /** Preserve the exact parent path so separate unpacked JARs cannot share a signer by name. */
    @Nonnull
    private static String baseName(@Nonnull String path) {
        int start = path.lastIndexOf('/') + 1;
        return path.substring(0, start)
                + path.substring(start, path.lastIndexOf('.')).toUpperCase(Locale.ROOT);
    }
}
