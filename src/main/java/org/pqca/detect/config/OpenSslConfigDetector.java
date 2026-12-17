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
package org.pqca.detect.config;

import jakarta.annotation.Nonnull;

import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.INode;

import org.cyclonedx.model.Bom;
import org.pqca.detect.Detector;
import org.pqca.detect.Findings;
import org.pqca.files.FileContent;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/** Reports the TLS and digest settings of an OpenSSL configuration file. */
public final class OpenSslConfigDetector implements Detector {
    @Nonnull private static final String FORMAT = "openssl";

    @Nonnull
    private static final Set<String> NAMES = Set.of("openssl.cnf", "openssl.cnf.dist");

    private final SuiteGroups suiteGroups = new SuiteGroups();

    /** Apply per-suite evidence after the shared mapper merges protocol occurrences. */
    public void applyGroups(Bom bom) {
        suiteGroups.apply(bom);
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull Findings findings) {
        String name = file.lowerCaseName();
        if (file.text().isEmpty() || !(NAMES.contains(name) || name.endsWith(".openssl.cnf"))) {
            return;
        }

        // A setting's value is copied into the report, so a line another detector reported as a
        // credential is never a setting.
        List<Setting> settings = new ArrayList<>();
        List<INode> assets = new ArrayList<>();
        var parsed = OpenSslConfigParser.parse(file.lines());
        var suites = new ArrayList<SuiteGroups.Offer>();
        for (Setting setting : parsed.settings()) {
            Integer line = setting.line();
            if (line != null && !findings.claimed(line)) {
                settings.add(setting);
                var resolved = TlsSettingResolver.resolve(setting, setting.locationIn(file.path()));
                assets.addAll(resolved);
                SuiteGroups.collect(suites, setting, resolved);
            }
        }
        if (!settings.isEmpty()) {
            suiteGroups.record(parsed.defaults(), settings, suites);
            findings.add(new Configuration(FORMAT, file.path(), settings, assets));
        }
    }
}
