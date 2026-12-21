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
package org.pqca.scan.file.detect.material;

import jakarta.annotation.Nonnull;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContext;

/** Debian selects packaged CA certificates by name, independently of traversal order. */
public final class DebianTrustConfigDetector implements Detector {
    @Override
    public boolean supports(@Nonnull FileContext context) {
        return context.file().path().equals("etc/ca-certificates.conf")
                && context.file().text().isPresent();
    }

    @Override
    public void detect(@Nonnull FileContext context) {
        // Only enabled entries under the shared CA directory qualify.
        for (String line : context.file().lines()) {
            String name = line.strip();
            if (name.endsWith(".crt")
                    && !name.startsWith("#")
                    && !name.startsWith("!")
                    && !name.startsWith("trust-source/")) {
                context.addTrustAnchor("usr/share/ca-certificates/" + name);
            }
        }
    }
}
