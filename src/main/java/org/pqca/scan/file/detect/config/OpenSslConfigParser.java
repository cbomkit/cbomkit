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
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.IntPredicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads the directives of an OpenSSL configuration file that the CBOM reports. Settings before the
 * first section header have no scope.
 */
final class OpenSslConfigParser {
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

    @Nonnull private static final Pattern SECTION = Pattern.compile("\\[\\s*([^]]+?)\\s*]");

    @Nonnull
    private static final Pattern DIRECTIVE =
            Pattern.compile("([A-Za-z0-9_.;$]+)\\s*=\\s*(.*?)\\s*");

    private OpenSslConfigParser() {}

    /** The reported directives with a value, in file order, each at the line that starts it. */
    @Nonnull
    static List<Setting> settings(@Nonnull List<String> lines, @Nonnull IntPredicate sensitive) {
        // Carry the current section across statements until the next header.
        List<Setting> settings = new ArrayList<>();
        @Nullable String section = null;
        boolean sensitiveSection = false;
        for (int index = 0; index < lines.size(); index++) {
            // Join a trailing backslash continuation and keep the line that starts the statement.
            int line = index + 1;
            boolean hidden = sensitive.test(line);
            StringBuilder statement = new StringBuilder(lines.get(index));
            while (statement.toString().endsWith("\\") && index + 1 < lines.size()) {
                statement.setLength(statement.length() - 1);
                statement.append(lines.get(++index));
                hidden |= sensitive.test(index + 1);
            }
            String text = stripComment(statement.toString()).strip();

            // A section name is copied into every setting until the next section.
            Matcher header = SECTION.matcher(text);
            if (header.matches()) {
                sensitiveSection = hidden;
                section = hidden ? null : header.group(1);
                continue;
            }
            if (hidden || sensitiveSection) {
                continue;
            }

            // Keep only recognized directives with a nonempty value.
            Matcher directive = DIRECTIVE.matcher(text);
            if (!directive.matches()) {
                continue;
            }
            @Nullable String key = DIRECTIVES.get(directive.group(1).toLowerCase(Locale.ROOT));
            String value = unquote(directive.group(2));
            if (key != null && !value.isEmpty()) {
                settings.add(
                        new Setting(
                                section == null ? List.of() : List.of(section), key, value, line));
            }
        }

        return settings;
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
