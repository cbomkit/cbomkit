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

import com.ibm.mapper.model.Configuration.Setting;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.pqca.scan.file.detect.ConfigurationContext;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.LineRange;

/**
 * Reads the directives of an OpenSSL configuration file that the CBOM reports. Settings before the
 * first section header have no scope.
 */
final class OpenSslConfigParser {
    @Nonnull static final String FORMAT = "openssl";

    // OpenSSL matches directive names case-insensitively. Report each with its documented case.
    @Nonnull
    private static final Map<String, String> DIRECTIVES =
            Map.ofEntries(
                    Map.entry("minprotocol", "MinProtocol"),
                    Map.entry("maxprotocol", "MaxProtocol"),
                    Map.entry("cipherstring", "CipherString"),
                    Map.entry("ciphersuites", "Ciphersuites"),
                    Map.entry("groups", "Groups"),
                    Map.entry("curves", "Curves"),
                    Map.entry("signaturealgorithms", "SignatureAlgorithms"),
                    Map.entry("options", "Options"),
                    Map.entry("cafile", "CAfile"),
                    Map.entry("capath", "CApath"),
                    Map.entry("default_md", "default_md"));

    @Nonnull private static final Pattern SECTION = Pattern.compile("\\[([^]]*)]");

    @Nonnull
    private static final Pattern DIRECTIVE =
            Pattern.compile("([A-Za-z0-9_.;$]+)\\s*=\\s*(.*?)\\s*");

    private OpenSslConfigParser() {}

    /** Report directives in file order, including all lines that supply their name and value. */
    static void parse(@Nonnull List<String> lines, @Nonnull ConfigurationContext context) {
        // Carry the current section across statements until the next header.
        @Nullable List<String> scope = List.of();
        @Nullable LineRange section = null;
        for (int index = 0; index < lines.size(); index++) {
            // A continued statement occupies every physical line up to the final fragment.
            int first = index + 1;
            StringBuilder statement = new StringBuilder(lines.get(index));
            while (!statement.isEmpty()
                    && statement.charAt(statement.length() - 1) == '\\'
                    && index + 1 < lines.size()) {
                statement.setLength(statement.length() - 1);
                statement.append(lines.get(++index));
            }
            String text = stripComment(statement.toString()).strip();

            // The section name contributes to each qualified key, even many lines later.
            Matcher header = SECTION.matcher(text);
            if (header.matches()) {
                String name = header.group(1).strip();
                scope = name.isEmpty() ? null : List.of(name);
                section = LineRange.of(first, index + 1);
                continue;
            }

            // The mapper rejects blank scope names. Skip this section until the next header.
            if (scope == null) {
                continue;
            }

            // Keep only recognized directives with a nonempty value.
            Matcher directive = DIRECTIVE.matcher(text);
            if (!directive.matches()) {
                continue;
            }
            @Nullable String key = DIRECTIVES.get(directive.group(1).toLowerCase(Locale.ROOT));
            String value = unquote(directive.group(2));
            if (key == null || value.isEmpty()) {
                continue;
            }

            // Keep the directive primary and leave unrelated lines between it and its header out.
            var directiveLines = LineRange.of(first, index + 1);
            var location =
                    section == null
                            ? FindingLocation.ranges(directiveLines)
                            : FindingLocation.ranges(directiveLines, section);
            context.addSetting(FORMAT, new Setting(scope, key, value), location);
        }
    }

    @Nonnull
    private static String stripComment(@Nonnull String line) {
        // A comment starts at an unescaped '#'. OpenSSL also treats ';' at the start as a comment.
        if (line.stripLeading().startsWith(";")) {
            return "";
        }

        // Skip escaped characters when looking for an inline comment.
        for (int i = 0; i < line.length(); i++) {
            if (line.charAt(i) == '\\') {
                i++;
            } else if (line.charAt(i) == '#') {
                return line.substring(0, i);
            }
        }

        return line;
    }

    @Nonnull
    private static String unquote(@Nonnull String value) {
        if (value.length() >= 2
                && (value.startsWith("\"") && value.endsWith("\"")
                        || value.startsWith("'") && value.endsWith("'"))) {
            return value.substring(1, value.length() - 1);
        }
        return value;
    }
}
