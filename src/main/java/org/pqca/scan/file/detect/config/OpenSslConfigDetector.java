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
package org.pqca.scan.file.detect.config;

import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.INode;
import jakarta.annotation.Nonnull;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.IntPredicate;
import org.pqca.scan.file.detect.ConfigurationContext;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;

/** Reports the TLS and digest settings of an OpenSSL configuration file. */
public final class OpenSslConfigDetector implements Detector<ConfigurationContext> {
    @Nonnull private static final String FORMAT = "openssl";

    @Nonnull private static final Set<String> NAMES = Set.of("openssl.cnf", "openssl.cnf.dist");

    @Override
    public boolean supports(@Nonnull FileContent file) {
        String name = file.lowerCaseName();
        return file.text().isPresent() && (NAMES.contains(name) || name.endsWith(".openssl.cnf"));
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull ConfigurationContext context) {
        context.addConfiguration(OpenSslConfigDetector::read, FindingLocation.wholeFile());
    }

    @Nonnull
    private static Optional<Configuration> read(
            @Nonnull FileContent file, @Nonnull IntPredicate sensitive) {
        // Defer reading values until all sensitive lines in the file are known.
        List<Setting> settings = OpenSslConfigParser.settings(file.lines(), sensitive);
        if (settings.isEmpty()) {
            return Optional.empty();
        }

        // Derive assets only from settings safe to include in the report.
        List<INode> assets = new ArrayList<>();
        for (Setting setting : settings) {
            assets.addAll(TlsSettingResolver.resolve(setting, setting.locationIn(file.path())));
        }
        return Optional.of(new Configuration(FORMAT, file.path(), settings, assets));
    }
}
