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
package org.pqca.scan.file.detect.pem;

import jakarta.annotation.Nonnull;
import java.util.Set;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.MaterialContext;
import org.pqca.scan.file.detect.parsing.ArmoredBlockLocator;

/** Recognizes keys, certificates, requests and bundles in PEM armor. */
public final class PemDetector implements Detector<MaterialContext> {
    @Nonnull
    private static final Set<String> LABELS =
            Set.of(
                    "PUBLIC KEY",
                    "RSA PUBLIC KEY",
                    "PRIVATE KEY",
                    "ENCRYPTED PRIVATE KEY",
                    "RSA PRIVATE KEY",
                    "DSA PRIVATE KEY",
                    "EC PRIVATE KEY",
                    "CERTIFICATE",
                    "X509 CERTIFICATE",
                    "TRUSTED CERTIFICATE",
                    "CERTIFICATE REQUEST",
                    "NEW CERTIFICATE REQUEST",
                    "PKCS7",
                    "CMS");

    @Override
    public boolean supports(@Nonnull FileContent file) {
        return file.text().orElse("").contains("-----BEGIN ")
                && ArmoredBlockLocator.inText(file).stream()
                        .anyMatch(block -> LABELS.contains(block.label()));
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull MaterialContext context) {
        for (var block : ArmoredBlockLocator.inText(file)) {
            if (LABELS.contains(block.label())) {
                PemParser.parse(block, file.location(block.location()), context);
            }
        }
    }
}
