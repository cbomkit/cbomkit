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
import org.pqca.scan.file.material.ConfigurationMapper;

/**
 * Reads the TLS, digest and key size settings described by <a
 * href="https://docs.openssl.org/3.5/man5/config/">OpenSSL config(5)</a>. Settings before the first
 * section header have no scope. Scanning never follows includes or expands variables.
 */
final class OpenSslConfigParser {
    // OpenSSL matches directive names case-insensitively. Report each with its documented case.
    @Nonnull
    private static final Map<String, String> TLS_COMMANDS =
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
                    Map.entry("capath", "CApath"));

    @Nonnull private static final Pattern SECTION = Pattern.compile("\\[([^]]*)]");

    // OpenSSL permits punctuation in command prefixes (crypto/conf/keysets.pl).
    @Nonnull
    private static final Pattern DIRECTIVE = Pattern.compile("([\\w.!%&*+,/;?@^~|$-]+)\\s*=\\s*");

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
            while (index + 1 < lines.size() && continues(lines.get(index))) {
                statement.setLength(statement.length() - 1);
                statement.append(lines.get(++index));
            }
            String text = statement.toString().strip();

            // The section name contributes to each qualified key, even many lines later.
            if (text.startsWith("[")) {
                Matcher header = SECTION.matcher(unquoteAndStripComment(text));
                if (!header.matches()) {
                    continue;
                }
                String name = header.group(1).strip();
                scope = name.isEmpty() ? null : List.of(name);
                section = LineRange.of(first, index + 1);
                continue;
            }

            // Skip blank scopes and legacy semicolon comments.
            if (scope == null || text.startsWith(";")) {
                continue;
            }

            // Keep only recognized directives with a nonempty value.
            Matcher directive = DIRECTIVE.matcher(text);
            if (!directive.lookingAt()) {
                continue;
            }
            @Nullable String key = directiveName(directive.group(1), scope);
            if (key == null) {
                continue;
            }
            String value = unquoteAndStripComment(text.substring(directive.end()));
            if (value.isEmpty()) {
                continue;
            }

            // Keep the directive primary and leave unrelated lines between it and its header out.
            var directiveLines = LineRange.of(first, index + 1);
            var location =
                    section == null
                            ? FindingLocation.ranges(directiveLines)
                            : FindingLocation.ranges(directiveLines, section);
            context.addSetting(
                    ConfigurationMapper.OPENSSL_FORMAT, new Setting(scope, key, value), location);
        }
    }

    private static boolean continues(@Nonnull String line) {
        return line.endsWith("\\") && !line.endsWith("\\\\");
    }

    @Nullable private static String directiveName(@Nonnull String name, @Nonnull List<String> scope) {
        // Only the req command reads default_bits, from its own section.
        if (name.equals("default_bits")) {
            return scope.equals(List.of("req")) ? name : null;
        }

        // The digest setting is outside OpenSSL's SSL configuration module.
        if (name.equalsIgnoreCase("default_md")) {
            return "default_md";
        }

        // SSL configurations can repeat a command by prefixing it up to the first dot.
        String command = name.substring(name.indexOf('.') + 1);
        return TLS_COMMANDS.get(command.toLowerCase(Locale.ROOT));
    }

    @Nonnull
    private static String unquoteAndStripComment(@Nonnull String text) {
        // Preserve escape sequences as written, even when they protect a quote or a hash.
        var value = new StringBuilder();
        int start = 0;
        char quote = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\\') {
                i++;
                continue;
            }

            // Trim only the unquoted text before an inline comment.
            if (quote == 0 && c == '#') {
                return value.append(text.substring(start, i).stripTrailing()).toString();
            }

            // Quoted and unquoted fragments can occur in the same value.
            if (quote == 0 && (c == '"' || c == '\'' || c == '`')) {
                quote = c;
            } else if (quote != 0 && c == quote) {
                quote = 0;
            } else {
                continue;
            }
            value.append(text, start, i);
            start = i + 1;
        }
        return value.append(text, start, text.length()).toString();
    }
}
