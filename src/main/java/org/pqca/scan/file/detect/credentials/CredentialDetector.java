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
package org.pqca.scan.file.detect.credentials;

import jakarta.annotation.Nonnull;
import java.util.List;
import org.pqca.scan.file.detect.CredentialContext;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.credentials.Betterleaks.Finding;

/**
 * Reports the matching Betterleaks rule ID and location to {@link CredentialContext}. Rule IDs are
 * strings defined by the {@code id} field in {@code betterleaks.toml}, so they can change with the
 * bundled rules. The secret and surrounding text stay in the detector.
 */
public final class CredentialDetector implements Detector<CredentialContext> {
    @Nonnull private static final String PRIVATE_KEY = "private-key";

    @Nonnull private final Confidence minimum;

    /** Reports the findings Betterleaks rates at least {@code minimum}. */
    public CredentialDetector(@Nonnull Confidence minimum) {
        this.minimum = minimum;
    }

    @Override
    public boolean supports(@Nonnull FileContent file) {
        return file.text().isPresent();
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull CredentialContext context) {
        // Scan the full text so matches retain their original line numbers.
        List<Finding> matches =
                Betterleaks.defaultRules().scan(file.path(), file.text().orElseThrow(), minimum);

        // Vendor patterns can also match inside the base64 body of a private key.
        List<Finding> privateKeys =
                matches.stream().filter(m -> m.ruleId().equals(PRIVATE_KEY)).toList();

        // Preserve the locations of optional parts for redaction without retaining secret values.
        for (Finding match : matches) {
            if (!match.ruleId().equals(PRIVATE_KEY) && within(match, privateKeys)) {
                continue;
            }
            context.addCredential(match.ruleId(), match.location());
        }
    }

    private static boolean within(@Nonnull Finding match, @Nonnull List<Finding> keys) {
        return keys.stream().anyMatch(k -> k.start() <= match.start() && match.end() <= k.end());
    }
}
