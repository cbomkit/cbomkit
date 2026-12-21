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

import com.ibm.mapper.model.Credential;
import jakarta.annotation.Nonnull;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.Findings;
import org.pqca.scan.file.detect.credentials.Betterleaks.Finding;

/**
 * Reports Betterleaks findings as credentials. A credential is named after its rule, e.g. {@code
 * jwt}, and records the line where Betterleaks locates it, never the secret or the text around it.
 */
public final class CredentialDetector implements Detector {
    @Nonnull private static final String PRIVATE_KEY = "private-key";

    @Nonnull private final Confidence minimum;

    /** Reports the findings Betterleaks rates at least {@code minimum}. */
    public CredentialDetector(@Nonnull Confidence minimum) {
        this.minimum = minimum;
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull Findings findings) {
        // Match credentials only in files decoded as text.
        Optional<String> text = file.text();
        if (text.isEmpty()) {
            return;
        }
        List<Finding> matches = Betterleaks.defaultRules().scan(file.path(), text.get(), minimum);

        // Vendor patterns can also match inside the base64 body of a private key.
        List<Finding> privateKeys =
                matches.stream().filter(m -> m.ruleId().equals(PRIVATE_KEY)).toList();

        // A line another detector reported, e.g. a decoded key block, is not reported again. A
        // line can hold several credentials, so claim the lines only after every match.
        List<Integer> claimed = new ArrayList<>();
        for (Finding match : matches) {
            if (!match.ruleId().equals(PRIVATE_KEY) && within(match, privateKeys)) {
                continue;
            }
            if (!findings.claimed(match.line())) {
                findings.add(new Credential(match.ruleId(), file.path(), match.line()));
                claimed.add(match.line());

                // An optional part may have suppressed a generic finding on a configuration line.
                claimed.addAll(match.partLines());
            }
        }

        claimed.forEach(line -> findings.claim(line, line));
    }

    private static boolean within(@Nonnull Finding match, @Nonnull List<Finding> keys) {
        return keys.stream().anyMatch(k -> k.start() <= match.start() && match.end() <= k.end());
    }
}
