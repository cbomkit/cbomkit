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
import jakarta.annotation.Nullable;

import com.ibm.mapper.model.Configuration.Setting;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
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
                    Map.entry("protocol", "Protocol"),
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
    private static final Pattern DIRECTIVE = Pattern.compile("([A-Za-z0-9_.;$]+)\\s*=\\s*(.*?)\\s*");

    private OpenSslConfigParser() {}

    /** The reported directives with a value, in file order, each at the line that starts it. */
    @Nonnull
    static List<Setting> settings(@Nonnull List<String> lines) {
        return parse(lines).settings();
    }

    record Parsed(List<Setting> settings, @Nullable List<String> defaults) {}

    static Parsed parse(List<String> lines) {
        List<Setting> settings = new ArrayList<>();
        Map<List<String>, String> links = new HashMap<>();
        boolean incomplete = false;
        @Nullable String section = null;
        for (int index = 0; index < lines.size(); index++) {
            // Join a trailing backslash continuation and keep the line that starts the statement.
            int line = index + 1;
            StringBuilder statement = new StringBuilder(lines.get(index));
            while (statement.toString().endsWith("\\") && index + 1 < lines.size()) {
                statement.setLength(statement.length() - 1);
                statement.append(lines.get(++index));
            }
            String text = stripComment(statement.toString()).strip();

            // Includes may override the effective context or settings outside this file.
            if (text.startsWith(".include")) {
                incomplete = true;
            }
            Matcher header = SECTION.matcher(text);
            if (header.matches()) {
                section = header.group(1);
                continue;
            }
            Matcher directive = DIRECTIVE.matcher(text);
            if (!directive.matches()) {
                continue;
            }
            String directiveName = directive.group(1);
            // SSL_CONF strips the prefix through the first dot so repeated commands
            // such as 2.Groups are applied in file order. Section links use literal names.
            String command = directiveName.substring(directiveName.indexOf('.') + 1);
            @Nullable String key = DIRECTIVES.get(command.toLowerCase(Locale.ROOT));
            String value = unquote(directive.group(2));
            if (directiveName.equals("openssl_conf") || directiveName.equals("ssl_conf")
                    || directiveName.equals("system_default")) {
                links.put(List.of(section == null ? "" : section, directiveName), value);
            }
            if (key != null && value.isEmpty()
                    && List.of("Groups", "Curves", "MinProtocol", "MaxProtocol", "Protocol",
                            "CipherString", "Ciphersuites").contains(key)) {
                incomplete = true;
            }
            if (key != null && !value.isEmpty()) {
                settings.add(
                        new Setting(section == null ? List.of() : List.of(section), key, value, line));
            }
        }
        return new Parsed(settings, incomplete ? null : defaultScope(links, settings));
    }

    // Follow the explicit configuration chain even when the sections use custom names.
    // A broken chain cannot safely fall back to a similarly named section.
    @Nullable
    private static List<String> defaultScope(Map<List<String>, String> links, List<Setting> settings) {
        String init = links.get(List.of("", "openssl_conf"));
        if (init == null && links.isEmpty()) {
            List<String> conventional = List.of("system_default_sect");
            return settings.stream().anyMatch(s -> s.scope().equals(conventional))
                    ? conventional : List.of();
        }
        String ssl = links.get(List.of(init == null ? "openssl_init" : init, "ssl_conf"));
        if (ssl == null || ssl.isBlank()) {
            return null;
        }
        String section = links.get(List.of(ssl, "system_default"));
        return section == null || section.isBlank() ? null : List.of(section);
    }

    @Nonnull
    private static String stripComment(@Nonnull String line) {
        // A comment starts at an unescaped '#'. OpenSSL also treats ';' at the start as a comment.
        if (line.stripLeading().startsWith(";")) {
            return "";
        }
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
