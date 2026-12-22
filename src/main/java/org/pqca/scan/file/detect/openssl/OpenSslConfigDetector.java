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
package org.pqca.scan.file.detect.openssl;

import jakarta.annotation.Nonnull;
import java.util.Set;
import org.pqca.scan.file.detect.ConfigurationContext;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;

/** Reports the TLS and digest settings of an OpenSSL configuration file. */
public final class OpenSslConfigDetector implements Detector<ConfigurationContext> {
    @Nonnull private static final Set<String> NAMES = Set.of("openssl.cnf", "openssl.cnf.dist");

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull ConfigurationContext context) {
        // Only read directives from recognized OpenSSL configuration files.
        String name = file.lowerCaseName();
        if (file.text().isPresent() && (NAMES.contains(name) || name.endsWith(".openssl.cnf"))) {
            OpenSslConfigParser.parse(file.lines(), context);
        }
    }
}
