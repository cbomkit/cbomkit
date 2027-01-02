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
package org.pqca.scan.file.detect.keygen;

import com.ibm.mapper.model.Configuration.Setting;
import jakarta.annotation.Nonnull;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.pqca.scan.file.detect.ConfigurationContext;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.LineRange;
import org.pqca.scan.file.material.ConfigurationMapper;

/** Reports the keys that Terraform {@code tls_private_key} resources create. */
public final class TerraformKeyDetector implements Detector<ConfigurationContext> {
    // Comments, here-documents and strings come first so braces inside them are not counted.
    @Nonnull
    private static final Pattern TOKEN =
            Pattern.compile(
                    "(?<skip>#[^\\n]*|//[^\\n]*|/\\*(?s:.*?)\\*/"
                            + "|<<-?(?<end>\\w+)\\r?\\n(?s:.*?)\\n[ \\t]*\\k<end>\\b"
                            + "|[ \\t\\r]+)"
                            + "|\"(?<string>(?:\\\\.|[^\"\\\\\\n])*)\""
                            + "|(?<word>[\\w.-]+)"
                            + "|(?<symbol>(?s:.))");

    @Nonnull
    private static final Set<String> ARGUMENTS = Set.of("algorithm", "rsa_bits", "ecdsa_curve");

    private record Token(@Nonnull String text, boolean string, int line) {
        boolean is(@Nonnull String symbol) {
            return !string && text.equals(symbol);
        }
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull ConfigurationContext context) {
        if (!file.lowerCaseName().endsWith(".tf")
                || !file.text().orElse("").contains("tls_private_key")) {
            return;
        }

        List<Token> tokens = tokens(file);
        int depth = 0;
        for (int i = 0; i < tokens.size(); i++) {
            if (depth == 0
                    && i + 3 < tokens.size()
                    && tokens.get(i).is("resource")
                    && tokens.get(i + 1).text().equals("tls_private_key")
                    && !tokens.get(i + 2).text().isBlank()
                    && tokens.get(i + 3).is("{")) {
                i = resource(tokens, i + 3, tokens.get(i + 2).text(), context);
            } else if (tokens.get(i).is("{")) {
                depth++;
            } else if (tokens.get(i).is("}")) {
                depth--;
            }
        }
    }

    /** Report the resource's own arguments and return the index of its closing brace. */
    private static int resource(
            @Nonnull List<Token> tokens,
            int open,
            @Nonnull String name,
            @Nonnull ConfigurationContext context) {
        int depth = 0;
        for (int i = open; i < tokens.size(); i++) {
            Token token = tokens.get(i);
            if (token.is("{")) {
                depth++;
            } else if (token.is("}")) {
                if (--depth == 0) {
                    return i;
                }
            } else if (depth == 1
                    && ARGUMENTS.contains(token.text())
                    && i + 2 < tokens.size()
                    && tokens.get(i + 1).is("=")) {
                Token value = tokens.get(i + 2);
                context.addSetting(
                        ConfigurationMapper.TERRAFORM_FORMAT,
                        new Setting(List.of("tls_private_key", name), token.text(), value.text()),
                        FindingLocation.ranges(LineRange.of(token.line(), value.line())));
            }
        }
        return tokens.size();
    }

    @Nonnull
    private static List<Token> tokens(@Nonnull FileContent file) {
        var tokens = new ArrayList<Token>();
        var matcher = TOKEN.matcher(file.text().orElse(""));
        while (matcher.find()) {
            if (matcher.group("skip") != null || "\n".equals(matcher.group("symbol"))) {
                continue;
            }
            boolean string = matcher.group("string") != null;
            String text = string ? matcher.group("string") : matcher.group();
            tokens.add(new Token(text, string, file.lineAt(matcher.start())));
        }
        return tokens;
    }
}
