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

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.Configuration.Setting;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.LineRange;

class OpenSslConfigParserTest {
    private record Reported(Setting setting, FindingLocation location) {}

    private static List<Reported> parse(String... lines) {
        // Capture the detector's reports before FileContext applies precedence.
        var reports = new ArrayList<Reported>();
        OpenSslConfigParser.parse(
                List.of(lines),
                (format, setting, location) -> {
                    assertEquals("openssl", format);
                    reports.add(new Reported(setting, location));
                });
        return reports;
    }

    @Test
    void reportsTheDirectiveFirstAndTheSectionAsASeparateRange() {
        // Span a directive across lines inside a named section.
        var reports =
                parse(
                        "Groups = X25519",
                        "[ system_default_sect ]",
                        "minprotocol = TLSv1.2 # inline comment",
                        "; a comment line",
                        "CipherString = \"ECDHE-RSA-AES128-GCM-SHA256:\\",
                        "  AES256-SHA\"",
                        "Unrelated = value",
                        "Options =");

        // Only the header and the directive contribute to each scoped setting.
        var scope = List.of("system_default_sect");
        var header = LineRange.of(2, 2);
        assertEquals(
                List.of(
                        new Reported(
                                new Setting(List.of(), "Groups", "X25519"),
                                FindingLocation.line(1)),
                        new Reported(
                                new Setting(scope, "MinProtocol", "TLSv1.2"),
                                FindingLocation.ranges(LineRange.of(3, 3), header)),
                        new Reported(
                                new Setting(
                                        scope,
                                        "CipherString",
                                        "ECDHE-RSA-AES128-GCM-SHA256:  AES256-SHA"),
                                FindingLocation.ranges(LineRange.of(5, 6), header))),
                reports);
    }

    @Test
    void keepsTheSameDirectiveInEachSection() {
        var reports = parse("[a]", "MinProtocol = TLSv1.2", "[b]", "MinProtocol = TLSv1");

        assertEquals(
                List.of("a:MinProtocol=TLSv1.2", "b:MinProtocol=TLSv1"),
                reports.stream()
                        .map(Reported::setting)
                        .map(s -> s.qualifiedKey() + "=" + s.value())
                        .toList());
    }

    @Test
    void anEscapedHashIsNotAComment() {
        var report = parse("CAfile = /etc/ssl/a\\#b.pem # comment").getFirst();
        assertEquals("/etc/ssl/a\\#b.pem", report.setting().value());
    }

    @Test
    void onlyAnUnquotedHashStartsAComment() {
        var reports =
                parse(
                        "CAfile = \"/etc/ssl/a#b.pem\" # comment",
                        "CApath = '/etc/ssl/#local ' # comment",
                        "CAfile = \"/etc/ssl/a\\\"#b.pem\" # comment",
                        "CAfile = /etc/ssl/'a#b'.pem # comment",
                        "CAfile = `a#b.pem` # comment");

        assertEquals(
                List.of(
                        "/etc/ssl/a#b.pem",
                        "/etc/ssl/#local ",
                        "/etc/ssl/a\\\"#b.pem",
                        "/etc/ssl/a#b.pem",
                        "a#b.pem"),
                reports.stream().map(report -> report.setting().value()).toList());
    }

    @Test
    void anEscapedBackslashEndsTheStatement() {
        var reports = parse("CApath = /etc/ssl/\\\\", "MinProtocol = TLSv1.3");

        assertEquals(
                List.of(
                        new Reported(
                                new Setting(List.of(), "CApath", "/etc/ssl/\\\\"),
                                FindingLocation.line(1)),
                        new Reported(
                                new Setting(List.of(), "MinProtocol", "TLSv1.3"),
                                FindingLocation.line(2))),
                reports);
    }

    @Test
    void onlyTlsCommandsIgnoreThePrefixThroughTheFirstDot() {
        var reports =
                parse(
                        "[tls]",
                        "1.minprotocol = TLSv1.2",
                        "client-2.MinProtocol = TLSv1.3",
                        "extra.1.MinProtocol = TLSv1",
                        "1.default_md = sha256");

        assertEquals(
                List.of(
                        new Setting(List.of("tls"), "MinProtocol", "TLSv1.2"),
                        new Setting(List.of("tls"), "MinProtocol", "TLSv1.3")),
                reports.stream().map(Reported::setting).toList());
    }

    @Test
    void keepsVariableReferencesLiteral() {
        var reports = parse("dir = /etc/ssl", "CApath = $dir", "CAfile = ${ENV::HOME}/ca.pem");

        assertEquals(
                List.of("$dir", "${ENV::HOME}/ca.pem"),
                reports.stream().map(report -> report.setting().value()).toList());
    }

    @Test
    void blankSectionsDoNotInheritThePreviousScopeOrPreventLaterReports() {
        var reports =
                parse(
                        "[first]",
                        "[ ]",
                        "MinProtocol = TLSv1",
                        "[]",
                        "Groups = X25519",
                        "[last]",
                        "MaxProtocol = TLSv1.3");
        assertEquals(1, reports.size());
        assertEquals("last:MaxProtocol", reports.getFirst().setting().qualifiedKey());
    }

    @Test
    void aContinuedSectionHeaderContributesItsFullRange() {
        var report = parse("[sys\\", "tem]", "# comment", "Groups = X25519").getFirst();
        assertEquals("system:Groups", report.setting().qualifiedKey());
        assertEquals(
                FindingLocation.ranges(LineRange.of(4, 4), LineRange.of(1, 2)), report.location());
    }
}
