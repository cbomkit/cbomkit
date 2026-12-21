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

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.Configuration.Setting;
import java.util.List;
import org.junit.jupiter.api.Test;

class OpenSslConfigParserTest {
    @Test
    void readsScopedDirectivesWithTheirStartingLine() {
        // Span a directive across lines inside a named section.
        List<Setting> settings =
                OpenSslConfigParser.settings(
                        List.of(
                                "Groups = X25519",
                                "[ system_default_sect ]",
                                "minprotocol = TLSv1.2 # inline comment",
                                "; a comment line",
                                "CipherString = \"ECDHE-RSA-AES128-GCM-SHA256:\\",
                                "  AES256-SHA\"",
                                "Unrelated = value",
                                "Options ="),
                        line -> false);

        // Compare the parsed scope and the first physical line of each setting.
        assertEquals(
                List.of(
                        new Setting(List.of(), "Groups", "X25519", 1),
                        new Setting(List.of("system_default_sect"), "MinProtocol", "TLSv1.2", 3),
                        new Setting(
                                List.of("system_default_sect"),
                                "CipherString",
                                "ECDHE-RSA-AES128-GCM-SHA256:  AES256-SHA",
                                5)),
                settings);
    }

    @Test
    void keepsTheSameDirectiveInEachSection() {
        List<Setting> settings =
                OpenSslConfigParser.settings(
                        List.of("[a]", "MinProtocol = TLSv1.2", "[b]", "MinProtocol = TLSv1"),
                        line -> false);

        assertEquals(
                List.of("a:MinProtocol=TLSv1.2", "b:MinProtocol=TLSv1"),
                settings.stream().map(s -> s.qualifiedKey() + "=" + s.value()).toList());
    }

    @Test
    void anEscapedHashIsNotAComment() {
        List<Setting> settings =
                OpenSslConfigParser.settings(
                        List.of("CAfile = /etc/ssl/a\\#b.pem # comment"), line -> false);

        assertEquals("/etc/ssl/a\\#b.pem", settings.getFirst().value());
    }

    @Test
    void aSensitiveSectionNameIsNeverCopiedIntoSettings() {
        var settings =
                OpenSslConfigParser.settings(
                        List.of("[hidden]", "MinProtocol = TLSv1", "[safe]", "Groups = X25519"),
                        line -> line == 1);
        assertEquals(List.of(new Setting(List.of("safe"), "Groups", "X25519", 4)), settings);
    }
}
