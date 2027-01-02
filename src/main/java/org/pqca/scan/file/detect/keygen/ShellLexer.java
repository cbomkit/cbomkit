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

import jakarta.annotation.Nonnull;
import java.util.ArrayList;
import java.util.List;

/**
 * Splits a shell script into simple commands. It joins continued lines, removes quotes and skips
 * comments and here-document bodies. It does not expand variables or command substitutions.
 */
final class ShellLexer {
    /** The words of one command and the one-based lines it spans. */
    record Command(@Nonnull List<String> words, int first, int last) {}

    private record HereDocument(@Nonnull String delimiter, boolean stripTabs) {}

    @Nonnull private final String text;
    @Nonnull private final List<Command> commands = new ArrayList<>();
    @Nonnull private final List<HereDocument> pending = new ArrayList<>();
    @Nonnull private List<String> words = new ArrayList<>();
    @Nonnull private final StringBuilder word = new StringBuilder();
    private boolean inWord;
    private int position;
    private int line = 1;
    private int first = 1;
    private int last = 1;

    private ShellLexer(@Nonnull String text) {
        this.text = text;
    }

    @Nonnull
    static List<Command> commands(@Nonnull String text) {
        var lexer = new ShellLexer(text);
        lexer.run();
        return lexer.commands;
    }

    private void run() {
        while (position < text.length()) {
            char c = text.charAt(position++);
            switch (c) {
                case '\\' -> escape();
                case '\'', '"' -> quoted(c);
                case '#' -> {
                    if (inWord) {
                        append(c);
                    } else {
                        while (position < text.length() && text.charAt(position) != '\n') {
                            position++;
                        }
                    }
                }
                case '<' -> redirect();
                case ' ', '\t', '\r' -> endWord();
                case '\n' -> {
                    endCommand();
                    line++;
                    skipHereDocuments();
                }
                case ';', '&', '|', '(', ')', '`' -> endCommand();
                default -> append(c);
            }
        }
        endCommand();
    }

    private void escape() {
        if (position >= text.length()) {
            return;
        }
        char next = text.charAt(position++);
        if (next == '\r' && position < text.length() && text.charAt(position) == '\n') {
            next = text.charAt(position++);
        }

        // A backslash before a newline joins the two lines.
        if (next == '\n') {
            line++;
        } else {
            append(next);
        }
    }

    private void quoted(char quote) {
        start();
        while (position < text.length()) {
            char c = text.charAt(position++);
            if (c == quote) {
                break;
            }
            if (c == '\\' && quote == '"' && position < text.length()) {
                c = text.charAt(position++);
            }
            if (c == '\n') {
                line++;
            }
            word.append(c);
        }
        last = line;
    }

    private void redirect() {
        endWord();
        if (position >= text.length() || text.charAt(position) != '<') {
            return;
        }
        position++;

        // <<< passes one word as input and has no body.
        if (position < text.length() && text.charAt(position) == '<') {
            position++;
            return;
        }
        boolean stripTabs = position < text.length() && text.charAt(position) == '-';
        if (stripTabs) {
            position++;
        }
        while (position < text.length() && " \t".indexOf(text.charAt(position)) >= 0) {
            position++;
        }
        var delimiter = new StringBuilder();
        while (position < text.length() && " \t\r\n;&|<>()".indexOf(text.charAt(position)) < 0) {
            char c = text.charAt(position++);
            if (c != '\'' && c != '"' && c != '\\') {
                delimiter.append(c);
            }
        }

        // A number here is a shift inside an arithmetic expression, not a delimiter.
        if (!delimiter.isEmpty() && !Character.isDigit(delimiter.charAt(0))) {
            pending.add(new HereDocument(delimiter.toString(), stripTabs));
        }
    }

    private void skipHereDocuments() {
        for (var document : pending) {
            while (position < text.length()) {
                int end = text.indexOf('\n', position);
                end = end < 0 ? text.length() : end;
                String body = text.substring(position, end).stripTrailing();
                position = Math.min(text.length(), end + 1);
                line++;
                if (document.stripTabs()) {
                    body = body.replaceFirst("^\t+", "");
                }
                if (body.equals(document.delimiter())) {
                    break;
                }
            }
        }
        pending.clear();
    }

    private void start() {
        if (words.isEmpty() && !inWord) {
            first = line;
        }
        inWord = true;
    }

    private void append(char c) {
        start();
        word.append(c);
        last = line;
    }

    private void endWord() {
        if (inWord) {
            words.add(word.toString());
            word.setLength(0);
            inWord = false;
        }
    }

    private void endCommand() {
        endWord();
        if (!words.isEmpty()) {
            commands.add(new Command(words, first, last));
            words = new ArrayList<>();
        }
    }
}
