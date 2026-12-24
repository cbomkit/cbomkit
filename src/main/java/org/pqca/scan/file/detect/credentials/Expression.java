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
package org.pqca.scan.file.detect.credentials;

import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * An interpreter for the subset of the Expr language that Betterleaks writes its rule filters in.
 *
 * <h2>Why this class exists</h2>
 *
 * <p>The CLI detects credentials with the default rules of Betterleaks, the successor to Gitleaks
 * (see {@link Betterleaks}). Each rule is a regex plus an optional <em>filter</em>, a boolean
 * expression that drops a match when it is {@code true}, for example:
 *
 * <pre>{@code
 * entropy(finding["secret"]) <= 3.5 || tokenRatio(finding["secret"]) >= 2.5
 * }</pre>
 *
 * <p>Betterleaks is written in Go and evaluates its filters with <a
 * href="https://github.com/expr-lang/expr">expr-lang/expr</a>, a Go expression library. Expr is
 * neither CEL nor any JVM expression language: it has its own syntax ({@code let x = ...; ...},
 * {@code #} in predicates, {@code ??}, backtick strings) and Go's semantics, where strings are byte
 * sequences. There is no Java implementation of Expr. CEL, SpEL, MVEL, JEXL and Jakarta EL parse
 * different languages, and Expr's only ports are to TypeScript and .NET. Running the rules without
 * their filters would report hundreds of placeholders, test values and checksums, and approximating
 * the filters would let results drift from Betterleaks'. So the CLI evaluates them itself, with
 * Expr's semantics, and needs no Go binary, native library or Go toolchain at runtime.
 *
 * <p>Expr is a large language, but the filters use little of it. The pinned rule file has 456 rule
 * filters, a global filter and a prefilter. 448 of them call {@code entropy}, 124 {@code
 * tokenRatio} and 26 {@code matchesAny}, combined with {@code ||}, {@code &&} and {@code !}. Ten,
 * chiefly those of the generic password and API-key rules, add {@code let}, conditionals, slices of
 * the surrounding text and a few string builtins. This class implements that subset, and all of
 * them parse and run.
 *
 * <h2>The supported subset</h2>
 *
 * <p>A program can use {@code let} bindings, {@code ;} sequences, the ternary operator, {@code ||},
 * {@code &&}, {@code !}, comparisons including chains such as {@code a < b < c}, {@code contains},
 * {@code startsWith}, {@code endsWith}, {@code matches}, {@code in}, their {@code not} forms,
 * {@code ??}, arithmetic, member access, optional chaining, indexing, slicing, array literals,
 * {@code map(array, {#})} and the builtins {@code len}, {@code lower}, {@code upper}, {@code
 * split}, {@code replace}, {@code join}, {@code repeat}, {@code min}, {@code max} and {@code
 * fromBase64}. Betterleaks' own functions, such as {@code entropy} and {@code matchesAny}, come
 * from the caller as {@link Function}s. Precedence, associativity and escapes follow Expr's {@code
 * parser/parser.go} and {@code parser/lexer}.
 *
 * <p>Anything else, such as map literals, the pipe operator, predicates such as {@code filter} or
 * {@code any}, or a function neither this class nor the caller defines, is a {@link
 * SyntaxException} when the program is parsed. {@link Betterleaks} then leaves that rule out and
 * lists it as skipped, rather than evaluating a filter it might get wrong. A newer rule file that
 * uses more of Expr therefore loses rules visibly instead of reporting differently. A global filter
 * that does not parse stops the rules from loading.
 *
 * <h2>Semantics that follow Go</h2>
 *
 * <ul>
 *   <li>String indices and slices count UTF-8 bytes, including a slice's implicit end. Filters use
 *       byte offsets such as {@code finding["match_start_idx"]}, so a string holds one char per
 *       byte; {@link #bytes} and {@link #text} convert. Expr's {@code len} counts Unicode code
 *       points (Go runes), counting each invalid byte as one.
 *   <li>Slice bounds are clamped into range, as Expr's {@code runtime.Slice} clamps them. An index
 *       out of range is an error.
 *   <li>Integers are {@link Long} and floats {@link Double}. {@code /} always yields a float and
 *       {@code %} an integer. Other values are {@link Boolean}, {@link List}, {@link Map} or {@code
 *       null}. Missing keys yield the map's zero value: {@code null} for the finding and an empty
 *       string for attributes.
 *   <li>{@code matches} uses RE2 through RE2J, as Go's {@code regexp} does. A constant pattern is
 *       compiled once, and an invalid one fails at parse time, as Expr's compiler fails.
 *   <li>A failed evaluation throws {@link EvaluationException}, where Expr returns an error.
 *       Betterleaks keeps a match whose filter fails, and so does {@link Betterleaks}.
 * </ul>
 *
 * <h2>How it is checked</h2>
 *
 * <p>{@code ExpressionTest} covers the language with synthetic programs. {@code
 * BetterleaksConformanceTest} replays Betterleaks' own rule tests, which exercise every filter
 * against the inputs it was written for. It runs in CI against the pinned Betterleaks tag. A
 * mismatch means this class, or the engine around it, evaluates a filter differently from Go.
 *
 * @see <a href="https://expr-lang.org/docs/language-definition">Expr language definition</a>
 * @see <a href="https://github.com/betterleaks/betterleaks/blob/v2.0.2/config/betterleaks.toml">
 *     Betterleaks 2.0.2 rules</a>
 */
final class Expression {
    /** A function the caller supplies, e.g. Betterleaks' {@code entropy}. */
    interface Function {
        @Nullable Object apply(@Nonnull List<Object> arguments);
    }

    /** A program the parser does not accept. */
    static final class SyntaxException extends IllegalArgumentException {
        SyntaxException(@Nonnull String message, int offset) {
            super(message + " at offset " + offset);
        }
    }

    /** An evaluation that fails, e.g. on an index out of range. */
    static final class EvaluationException extends RuntimeException {
        EvaluationException(@Nonnull String message) {
            super(message);
        }
    }

    @Nonnull private final Node root;

    private Expression(@Nonnull Node root) {
        this.root = root;
    }

    /** The builtins this class implements, as Expr names them. */
    @Nonnull
    static final Set<String> BUILTINS =
            Set.of(
                    "len",
                    "lower",
                    "upper",
                    "split",
                    "replace",
                    "join",
                    "repeat",
                    "min",
                    "max",
                    "fromBase64",
                    "map");

    /** Parses a program that calls only builtins. */
    @Nonnull
    static Expression parse(@Nonnull String source) {
        return parse(source, Set.of(), Set.of());
    }

    /**
     * Checks names against the caller's functions and variables at rule load time. An unsupported
     * filter must not fail open on every match.
     */
    @Nonnull
    static Expression parse(
            @Nonnull String source,
            @Nonnull Set<String> functions,
            @Nonnull Set<String> variables) {
        // Parse a complete sequence and reject any trailing tokens.
        Parser parser = new Parser(new Lexer(source).tokens(), functions, variables);
        Node root = parser.sequence();
        parser.expect(Kind.EOF, null);

        return new Expression(root);
    }

    /** Evaluates the program to a boolean, as Expr's {@code AsBool} option requires. */
    boolean test(@Nonnull Map<String, Object> values, @Nonnull Map<String, Function> functions) {
        return truth(root.eval(new Scope(values, functions, null, null, null)));
    }

    // ---- Go strings -----------------------------------------------------------------------------

    /** A string as Go holds it: one char per UTF-8 byte. */
    @Nonnull
    static String bytes(@Nonnull String text) {
        return isAscii(text)
                ? text
                : new String(text.getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
    }

    /**
     * The text of Go bytes, decoded as Go decodes runes: a byte that starts no valid UTF-8 sequence
     * becomes U+FFFD on its own. A slice of a file can cut a sequence apart.
     */
    @Nonnull
    static String text(@Nonnull String bytes) {
        if (isAscii(bytes)) {
            return bytes;
        }

        // Match Go's UTF-8 decoding by consuming one byte for each invalid sequence.
        StringBuilder out = new StringBuilder(bytes.length());
        for (int i = 0; i < bytes.length(); ) {
            int width = runeWidth(bytes, i);
            if (width == 0) {
                out.append('\uFFFD');
                i++;
            } else {
                out.append(
                        new String(
                                bytes.substring(i, i + width).getBytes(StandardCharsets.ISO_8859_1),
                                StandardCharsets.UTF_8));
                i += width;
            }
        }

        return out.toString();
    }

    /** The length of the valid UTF-8 sequence at {@code i}, or 0, by Go's acceptance ranges. */
    private static int runeWidth(@Nonnull String bytes, int i) {
        // ASCII bytes already represent a complete rune.
        int b0 = bytes.charAt(i);
        if (b0 < 0x80) {
            return 1;
        }

        // The second byte rules out overlong encodings, surrogates and values above U+10FFFF.
        int width;
        int low = 0x80;
        int high = 0xBF;
        if (b0 >= 0xC2 && b0 <= 0xDF) {
            width = 2;
        } else if (b0 >= 0xE0 && b0 <= 0xEF) {
            width = 3;
            if (b0 == 0xE0) {
                low = 0xA0;
            } else if (b0 == 0xED) {
                high = 0x9F;
            }
        } else if (b0 >= 0xF0 && b0 <= 0xF4) {
            width = 4;
            if (b0 == 0xF0) {
                low = 0x90;
            } else if (b0 == 0xF4) {
                high = 0x8F;
            }
        } else {
            return 0;
        }

        // Check for truncation before indexing the continuation bytes.
        if (i + width > bytes.length()) {
            return 0;
        }
        for (int k = 1; k < width; k++) {
            int b = bytes.charAt(i + k);
            if (b < (k == 1 ? low : 0x80) || b > (k == 1 ? high : 0xBF)) {
                return 0;
            }
        }

        return width;
    }

    private static boolean isAscii(@Nonnull String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) >= 0x80) {
                return false;
            }
        }

        return true;
    }

    /** Go's strings.ToLower on bytes: each rune's simple lower-case mapping. */
    @Nonnull
    static String lowerCase(@Nonnull String bytes) {
        if (isAscii(bytes)) {
            return bytes.toLowerCase(Locale.ROOT);
        }

        // Convert one code point at a time to avoid case mappings that expand a rune.
        StringBuilder out = new StringBuilder();
        text(bytes).codePoints().forEach(c -> out.appendCodePoint(Character.toLowerCase(c)));
        return bytes(out.toString());
    }

    @Nonnull
    private static String upperCase(@Nonnull String bytes) {
        StringBuilder out = new StringBuilder();
        text(bytes).codePoints().forEach(c -> out.appendCodePoint(Character.toUpperCase(c)));
        return bytes(out.toString());
    }

    // ---- Nodes ----------------------------------------------------------------------------------

    private interface Node {
        @Nullable Object eval(@Nonnull Scope scope);
    }

    /** A value known when parsing, so a literal list or a {@code matches} pattern is built once. */
    private record Constant(@Nullable Object value) implements Node {
        @Nullable @Override
        public Object eval(@Nonnull Scope scope) {
            return value;
        }
    }

    /** The caller's values and functions, and the {@code let} bindings around a node. */
    private record Scope(
            @Nonnull Map<String, Object> values,
            @Nonnull Map<String, Function> functions,
            @Nullable Scope parent,
            @Nullable String name,
            @Nullable Object value) {
        @Nullable Object lookup(@Nonnull String identifier) {
            // Search the innermost binding first, including bindings whose value is nil.
            for (Scope s = this; s != null; s = s.parent) {
                if (identifier.equals(s.name)) {
                    return s.value;
                }
            }

            // Fall back to the variables supplied by the caller.
            if (!values.containsKey(identifier)) {
                throw new EvaluationException("unknown name " + identifier);
            }
            return values.get(identifier);
        }

        @Nonnull
        Scope bind(@Nonnull String identifier, @Nullable Object bound) {
            return new Scope(values, functions, this, identifier, bound);
        }
    }

    // ---- Lexer ----------------------------------------------------------------------------------

    private enum Kind {
        IDENTIFIER,
        NUMBER,
        STRING,
        OPERATOR,
        BRACKET,
        EOF
    }

    private record Token(@Nonnull Kind kind, @Nonnull String value, int offset) {
        boolean is(@Nonnull Kind k, @Nullable String v) {
            return kind == k && (v == null || value.equals(v));
        }
    }

    private static final class Lexer {
        @Nonnull
        private static final List<String> WORD_OPERATORS =
                List.of(
                        "in",
                        "or",
                        "and",
                        "not",
                        "matches",
                        "contains",
                        "startsWith",
                        "endsWith",
                        "let");

        @Nonnull
        private static final List<String> DOUBLE_OPERATORS =
                List.of("||", "&&", "==", "!=", "<=", ">=", "??", "?.", "..", "**");

        @Nonnull private final String source;
        @Nonnull private final List<Token> tokens = new ArrayList<>();
        private int at;

        Lexer(@Nonnull String source) {
            this.source = source;
        }

        @Nonnull
        List<Token> tokens() {
            while (true) {
                // End the stream at the first position after trailing whitespace and comments.
                skipSpaceAndComments();
                if (at >= source.length()) {
                    tokens.add(new Token(Kind.EOF, "", at));
                    return tokens;
                }

                // Save the source offset before consuming the token.
                int start = at;
                char c = source.charAt(at);
                if (c == '"' || c == '\'') {
                    tokens.add(new Token(Kind.STRING, bytes(quoted(c)), start));
                } else if (c == '`') {
                    tokens.add(new Token(Kind.STRING, bytes(raw()), start));
                } else if (isDigit(c) || c == '.' && isDigit(peekNext())) {
                    tokens.add(new Token(Kind.NUMBER, number(), start));
                } else if (isIdentifierPart(c) && !isDigit(c)) {
                    while (at < source.length() && isIdentifierPart(source.charAt(at))) {
                        at++;
                    }

                    // Classify word operators only after reading the entire identifier.
                    String word = source.substring(start, at);
                    Kind kind = WORD_OPERATORS.contains(word) ? Kind.OPERATOR : Kind.IDENTIFIER;
                    tokens.add(new Token(kind, word, start));
                } else if ("([{)]}".indexOf(c) >= 0) {
                    at++;
                    tokens.add(new Token(Kind.BRACKET, String.valueOf(c), start));
                } else {
                    tokens.add(new Token(Kind.OPERATOR, operator(), start));
                }
            }
        }

        private char peekNext() {
            return at + 1 < source.length() ? source.charAt(at + 1) : '\0';
        }

        private static boolean isDigit(char c) {
            return c >= '0' && c <= '9';
        }

        private static boolean isIdentifierPart(char c) {
            return Character.isLetterOrDigit(c) || c == '_' || c == '$';
        }

        private void skipSpaceAndComments() {
            while (at < source.length()) {
                if (Character.isWhitespace(source.charAt(at))) {
                    at++;
                } else if (source.startsWith("//", at)) {
                    int end = source.indexOf('\n', at);
                    at = end < 0 ? source.length() : end + 1;
                } else if (source.startsWith("/*", at)) {
                    int end = source.indexOf("*/", at + 2);
                    if (end < 0) {
                        throw new SyntaxException("unclosed comment", at);
                    }
                    at = end + 2;
                } else {
                    return;
                }
            }
        }

        @Nonnull
        private String operator() {
            // Prefer the longest operator when two forms share a prefix.
            for (String op : DOUBLE_OPERATORS) {
                if (source.startsWith(op, at)) {
                    at += op.length();
                    return op;
                }
            }

            // Reject unknown punctuation at its original offset.
            char c = source.charAt(at);
            if ("|&!=<>+-*/%^?:,;.#".indexOf(c) < 0) {
                throw new SyntaxException("unrecognized character '" + c + "'", at);
            }
            at++;
            return String.valueOf(c);
        }

        @Nonnull
        private String number() {
            // Keep the range operator separate from a decimal point.
            int start = at;
            boolean hex = source.startsWith("0x", start) || source.startsWith("0X", start);
            while (at < source.length()) {
                char c = source.charAt(at);
                if (!isIdentifierPart(c) && !(c == '.' && peekNext() != '.')) {
                    break;
                }
                at++;

                // A sign belongs to a decimal exponent, but E is also a hexadecimal digit.
                if (!hex
                        && (c == 'e' || c == 'E')
                        && at < source.length()
                        && (source.charAt(at) == '+' || source.charAt(at) == '-')) {
                    at++;
                }
            }

            return source.substring(start, at).replace("_", "");
        }

        /** A raw string, in which a doubled backtick stands for one. */
        @Nonnull
        private String raw() {
            int start = at++;
            StringBuilder out = new StringBuilder();
            while (true) {
                if (at >= source.length()) {
                    throw new SyntaxException("literal not terminated", start);
                }

                char c = source.charAt(at++);
                if (c != '`') {
                    out.append(c);
                } else if (at < source.length() && source.charAt(at) == '`') {
                    out.append('`');
                    at++;
                } else {
                    return out.toString();
                }
            }
        }

        /** A quoted string with Expr's escapes, which are Go's. */
        @Nonnull
        private String quoted(char quote) {
            int start = at++;
            StringBuilder out = new StringBuilder();
            while (true) {
                if (at >= source.length() || source.charAt(at) == '\n') {
                    throw new SyntaxException("literal not terminated", start);
                }

                char c = source.charAt(at++);
                if (c == quote) {
                    return out.toString();
                }

                if (c == '\r') {
                    // Expr normalizes a literal's line breaks before unescaping it.
                    out.append('\n');
                } else if (c != '\\') {
                    out.append(c);
                } else if (at >= source.length()) {
                    throw new SyntaxException("unable to unescape string", start);
                } else {
                    escape(out, source.charAt(at++), start);
                }
            }
        }

        private void escape(@Nonnull StringBuilder out, char e, int start) {
            switch (e) {
                case 'a' -> out.append('\u0007');
                case 'b' -> out.append('\b');
                case 'f' -> out.append('\f');
                case 'n' -> out.append('\n');
                case 'r' -> out.append('\r');
                case 't' -> out.append('\t');
                case 'v' -> out.append('\u000B');
                case '\\', '\'', '"', '`', '?' -> out.append(e);
                case 'x', 'X' -> out.appendCodePoint(digits(2, 16, start));
                case 'u' -> out.appendCodePoint(digits(4, 16, start));
                case 'U' -> out.appendCodePoint(digits(8, 16, start));
                case '0', '1', '2', '3' -> {
                    // Include the first octal digit already consumed by the caller.
                    at--;
                    out.appendCodePoint(digits(3, 8, start));
                }
                default -> throw new SyntaxException("unable to unescape string", start);
            }
        }

        private int digits(int count, int radix, int start) {
            // Require the full escape before advancing the lexer.
            if (at + count > source.length()) {
                throw new SyntaxException("unable to unescape string", start);
            }

            // Reject signed values and code points outside the Unicode range.
            String digits = source.substring(at, at + count);
            try {
                int value = Integer.parseUnsignedInt(digits, radix);
                if (digits.startsWith("+") || !Character.isValidCodePoint(value)) {
                    throw new SyntaxException("unable to unescape string", start);
                }
                at += count;
                return value;
            } catch (NumberFormatException e) {
                throw new SyntaxException("unable to unescape string", start);
            }
        }
    }

    // ---- Parser ---------------------------------------------------------------------------------

    @Nonnull
    private static final Map<String, Integer> BINARY =
            Map.ofEntries(
                    Map.entry("or", 10),
                    Map.entry("||", 10),
                    Map.entry("and", 15),
                    Map.entry("&&", 15),
                    Map.entry("==", 20),
                    Map.entry("!=", 20),
                    Map.entry("<", 20),
                    Map.entry(">", 20),
                    Map.entry("<=", 20),
                    Map.entry(">=", 20),
                    Map.entry("in", 20),
                    Map.entry("matches", 20),
                    Map.entry("contains", 20),
                    Map.entry("startsWith", 20),
                    Map.entry("endsWith", 20),
                    Map.entry("+", 30),
                    Map.entry("-", 30),
                    Map.entry("*", 60),
                    Map.entry("/", 60),
                    Map.entry("%", 60),
                    Map.entry("??", 500));

    @Nonnull
    private static final List<String> NEGATABLE =
            List.of("in", "matches", "contains", "startsWith", "endsWith");

    @Nonnull private static final List<String> COMPARISONS = List.of("<", ">", "<=", ">=");

    /** A recursive-descent port of Expr's parser.go for the supported subset. */
    private static final class Parser {
        @Nonnull private final List<Token> tokens;
        @Nonnull private final Set<String> functions;
        @Nonnull private final Set<String> variables;
        private int at;
        private int predicateDepth;

        Parser(
                @Nonnull List<Token> tokens,
                @Nonnull Set<String> functions,
                @Nonnull Set<String> variables) {
            this.tokens = tokens;
            this.functions = functions;
            this.variables = new HashSet<>(variables);
        }

        @Nonnull
        private Token current() {
            return tokens.get(at);
        }

        private boolean accept(@Nonnull Kind kind, @Nullable String value) {
            if (current().is(kind, value)) {
                at++;
                return true;
            }
            return false;
        }

        @Nonnull
        Token expect(@Nonnull Kind kind, @Nullable String value) {
            Token token = current();
            if (!token.is(kind, value)) {
                throw new SyntaxException(
                        "expected "
                                + (value == null ? kind : value)
                                + ", got '"
                                + token.value
                                + "'",
                        token.offset);
            }
            at++;
            return token;
        }

        /** Expressions separated by {@code ;}, whose value is the last one's. */
        @Nonnull
        Node sequence() {
            // Allow a final semicolon without requiring another expression.
            List<Node> nodes = new ArrayList<>(List.of(expression(0)));
            while (accept(Kind.OPERATOR, ";")) {
                if (current().is(Kind.EOF, null)) {
                    break;
                }
                nodes.add(expression(0));
            }

            // Avoid wrapping a single expression in a sequence node.
            if (nodes.size() == 1) {
                return nodes.getFirst();
            }

            // Evaluate in source order and return the final value.
            return scope -> {
                Object value = null;
                for (Node node : nodes) {
                    value = node.eval(scope);
                }
                return value;
            };
        }

        /**
         * Precedence climbing as in parseExpression. All supported operators are left-associative.
         */
        @Nonnull
        private Node expression(int precedence) {
            // Reserve the binding name only for the body of the let expression.
            if (precedence == 0 && accept(Kind.OPERATOR, "let")) {
                Token binding = expect(Kind.IDENTIFIER, null);
                String name = binding.value;
                if (variables.contains(name)
                        || functions.contains(name)
                        || BUILTINS.contains(name)) {
                    throw new SyntaxException("cannot redeclare " + name, binding.offset);
                }

                expect(Kind.OPERATOR, "=");
                Node value = expression(0);
                expect(Kind.OPERATOR, ";");

                variables.add(name);
                Node body = sequence();
                variables.remove(name);
                return scope -> body.eval(scope.bind(name, value.eval(scope)));
            }

            // Consume binary operators that bind at least as tightly as the caller requires.
            Node left = unary();
            String previous = "";
            while (current().kind == Kind.OPERATOR) {
                Token token = current();
                String op = token.value;
                boolean negate = false;

                // Treat "not in" and similar pairs as one negated operation.
                if (op.equals("not")) {
                    Token next = tokens.get(at + 1);
                    if (next.kind != Kind.OPERATOR
                            || !NEGATABLE.contains(next.value)
                            || BINARY.get(next.value) < precedence) {
                        break;
                    }
                    at++;
                    op = next.value;
                    negate = true;
                }

                // Leave lower-precedence operators for the caller.
                Integer p = BINARY.get(op);
                if (p == null || p < precedence) {
                    break;
                }
                if (previous.equals("??") && !op.equals("??")) {
                    throw new SyntaxException("?? cannot be mixed with " + op, token.offset);
                }

                at++;
                Node binary =
                        COMPARISONS.contains(op)
                                ? comparison(left, op, p)
                                : binary(op, left, expression(p + 1));
                left = negate ? scope -> !truth(binary.eval(scope)) : binary;
                previous = op;
            }

            // Parse the conditional after its entire condition has been assembled.
            if (precedence == 0) {
                left = conditional(left);
            }

            return left;
        }

        /** {@code a < b < c} means {@code a < b && b < c}, as in parseComparison. */
        @Nonnull
        private Node comparison(@Nonnull Node left, @Nonnull String op, int precedence) {
            // Use the right operand of each comparison as the left operand of the next.
            Node operand = expression(precedence + 1);
            Node root = binary(op, left, operand);
            while (current().kind == Kind.OPERATOR && COMPARISONS.contains(current().value)) {
                String next = current().value;
                at++;
                Node right = expression(precedence + 1);
                root = binary("&&", root, binary(next, operand, right));
                operand = right;
            }

            return root;
        }

        @Nonnull
        private Node conditional(@Nonnull Node node) {
            while (accept(Kind.OPERATOR, "?")) {
                // An omitted middle branch reuses the condition as its value.
                Node condition = node;
                Node then;
                if (accept(Kind.OPERATOR, ":")) {
                    then = condition;
                } else {
                    then = expression(0);
                    expect(Kind.OPERATOR, ":");
                }

                // Evaluate only the chosen branch in the caller's scope.
                Node otherwise = expression(0);
                node =
                        scope ->
                                truth(condition.eval(scope))
                                        ? then.eval(scope)
                                        : otherwise.eval(scope);
            }

            return node;
        }

        @Nonnull
        private Node unary() {
            // Logical negation and numeric signs bind at different precedences.
            Token token = current();
            if (token.is(Kind.OPERATOR, "!") || token.is(Kind.OPERATOR, "not")) {
                at++;
                Node operand = expression(50);
                return postfix(scope -> !truth(operand.eval(scope)));
            }
            if (token.is(Kind.OPERATOR, "-") || token.is(Kind.OPERATOR, "+")) {
                at++;
                Node operand = expression(90);
                boolean minus = token.value.equals("-");
                return postfix(scope -> negate(operand.eval(scope), minus));
            }

            // Allow property access and indexing after grouped expressions and predicate variables.
            if (accept(Kind.BRACKET, "(")) {
                Node inner = sequence();
                expect(Kind.BRACKET, ")");
                return postfix(inner);
            }
            if (predicateDepth > 0 && accept(Kind.OPERATOR, "#")) {
                return postfix(scope -> scope.lookup("#"));
            }

            return postfix(primary());
        }

        @Nonnull
        private Node primary() {
            Token token = current();
            switch (token.kind) {
                case IDENTIFIER -> {
                    at++;
                    return switch (token.value) {
                        case "true" -> new Constant(true);
                        case "false" -> new Constant(false);
                        case "nil" -> new Constant(null);
                        default -> {
                            // Check function names separately from variable references.
                            if (current().is(Kind.BRACKET, "(")) {
                                if (!BUILTINS.contains(token.value)
                                        && !functions.contains(token.value)) {
                                    throw new SyntaxException(
                                            "unknown function " + token.value, token.offset);
                                }
                                yield call(token.value);
                            }

                            String name = token.value;
                            if (!variables.contains(name)) {
                                throw new SyntaxException("unknown name " + name, token.offset);
                            }
                            yield scope -> scope.lookup(name);
                        }
                    };
                }
                case NUMBER -> {
                    at++;
                    return new Constant(number(token));
                }
                case STRING -> {
                    at++;
                    return new Constant(token.value);
                }
                default -> {
                    if (accept(Kind.BRACKET, "[")) {
                        return array();
                    }
                    throw new SyntaxException(
                            "unexpected token '" + token.value + "'", token.offset);
                }
            }
        }

        /** An array literal. A list of constants is built once, so callers can cache on it. */
        @Nonnull
        private Node array() {
            // Parse comma-separated expressions, allowing a trailing comma.
            List<Node> items = new ArrayList<>();
            while (!current().is(Kind.BRACKET, "]")) {
                if (!items.isEmpty()) {
                    expect(Kind.OPERATOR, ",");
                    if (current().is(Kind.BRACKET, "]")) {
                        break;
                    }
                }
                items.add(expression(0));
            }
            expect(Kind.BRACKET, "]");

            // Share constant arrays across evaluations.
            if (items.stream().allMatch(i -> i instanceof Constant(var value) && value != null)) {
                return new Constant(items.stream().map(i -> ((Constant) i).value).toList());
            }

            // Evaluate dynamic entries in the current scope.
            return scope -> {
                List<Object> values = new ArrayList<>(items.size());
                for (Node item : items) {
                    values.add(item.eval(scope));
                }
                return values;
            };
        }

        @Nonnull
        private static Object number(@Nonnull Token token) {
            String value = token.value.toLowerCase(Locale.ROOT);
            try {
                // Handle base prefixes before looking for a decimal exponent.
                if (value.startsWith("0x")) {
                    return Long.parseLong(value.substring(2), 16);
                }
                if (value.startsWith("0o")) {
                    return Long.parseLong(value.substring(2), 8);
                }
                if (value.startsWith("0b")) {
                    return Long.parseLong(value.substring(2), 2);
                }

                if (value.contains(".") || value.contains("e")) {
                    return Double.parseDouble(value);
                }
                return Long.parseLong(value);
            } catch (NumberFormatException e) {
                throw new SyntaxException("invalid number " + token.value, token.offset);
            }
        }

        @Nonnull
        private Node postfix(@Nonnull Node node) {
            while (true) {
                if (current().is(Kind.OPERATOR, ".") || current().is(Kind.OPERATOR, "?.")) {
                    // Accept operator words as field names after a dot.
                    boolean optional = current().value.equals("?.");
                    at++;
                    Token property = current();
                    if (property.kind != Kind.IDENTIFIER && property.kind != Kind.OPERATOR) {
                        throw new SyntaxException("expected name", property.offset);
                    }
                    at++;

                    // Evaluate the receiver once, including for optional access.
                    Node target = node;
                    String key = property.value;
                    node =
                            scope -> {
                                Object value = target.eval(scope);
                                return optional && value == null ? null : member(value, key);
                            };
                } else if (accept(Kind.BRACKET, "[")) {
                    // A colon distinguishes a slice with optional bounds from a single index.
                    Node target = node;
                    if (accept(Kind.OPERATOR, ":")) {
                        Node to = current().is(Kind.BRACKET, "]") ? null : expression(0);
                        node = slice(target, null, to);
                    } else {
                        Node from = expression(0);
                        if (accept(Kind.OPERATOR, ":")) {
                            Node to = current().is(Kind.BRACKET, "]") ? null : expression(0);
                            node = slice(target, from, to);
                        } else {
                            node = scope -> member(target.eval(scope), from.eval(scope));
                        }
                    }
                    expect(Kind.BRACKET, "]");
                } else {
                    return node;
                }
            }
        }

        @Nonnull
        private Node call(@Nonnull String name) {
            expect(Kind.BRACKET, "(");

            // The second argument to map is a predicate with its own item binding.
            if (name.equals("map")) {
                Node array = expression(0);
                expect(Kind.OPERATOR, ",");
                Node predicate = predicate();
                accept(Kind.OPERATOR, ",");
                expect(Kind.BRACKET, ")");

                // Bind # separately for each item.
                return scope -> {
                    List<Object> mapped = new ArrayList<>();
                    for (Object item : list(array.eval(scope))) {
                        mapped.add(predicate.eval(scope.bind("#", item)));
                    }
                    return mapped;
                };
            }

            // Ordinary calls take a list of expressions and an optional trailing comma.
            List<Node> arguments = new ArrayList<>();
            while (!current().is(Kind.BRACKET, ")")) {
                if (!arguments.isEmpty()) {
                    expect(Kind.OPERATOR, ",");
                    if (current().is(Kind.BRACKET, ")")) {
                        break;
                    }
                }
                arguments.add(expression(0));
            }
            expect(Kind.BRACKET, ")");

            // Evaluate arguments before dispatching to a supplied function or a built-in.
            return scope -> {
                List<Object> values = new ArrayList<>(arguments.size());
                for (Node argument : arguments) {
                    values.add(argument.eval(scope));
                }

                Function supplied = scope.functions.get(name);
                return supplied != null ? supplied.apply(values) : builtin(name, values);
            };
        }

        /** A predicate: one expression, or a sequence in braces. {@code #} is the item. */
        @Nonnull
        private Node predicate() {
            // Allow # only while parsing the predicate body.
            boolean braces = accept(Kind.BRACKET, "{");
            predicateDepth++;
            Node body = braces ? sequence() : expression(0);
            predicateDepth--;

            if (braces) {
                expect(Kind.BRACKET, "}");
            }

            return body;
        }

        @Nonnull
        private Node binary(@Nonnull String op, @Nonnull Node left, @Nonnull Node right) {
            return switch (op) {
                case "||", "or" -> scope -> truth(left.eval(scope)) || truth(right.eval(scope));
                case "&&", "and" -> scope -> truth(left.eval(scope)) && truth(right.eval(scope));
                case "??" ->
                        scope -> {
                            Object value = left.eval(scope);
                            return value != null ? value : right.eval(scope);
                        };
                case "matches" -> matches(left, right);
                default -> scope -> apply(op, left.eval(scope), right.eval(scope));
            };
        }

        /** As Expr does, a constant pattern is compiled once and must be valid to parse. */
        @Nonnull
        private Node matches(@Nonnull Node left, @Nonnull Node right) {
            if (right instanceof Constant(String pattern)) {
                Pattern compiled;
                try {
                    compiled = Pattern.compile(text(pattern));
                } catch (PatternSyntaxException e) {
                    throw new SyntaxException("invalid pattern: " + e.getDescription(), 0);
                }

                return scope -> {
                    Object value = left.eval(scope);
                    return value != null && compiled.matcher(text(string(value))).find();
                };
            }

            // Dynamic patterns can be checked only after both operands have been evaluated.
            return scope -> {
                Object value = left.eval(scope);
                Object pattern = right.eval(scope);
                if (value == null || pattern == null) {
                    return false;
                }

                try {
                    return Pattern.compile(text(string(pattern)))
                            .matcher(text(string(value)))
                            .find();
                } catch (PatternSyntaxException e) {
                    throw new EvaluationException("invalid pattern: " + e.getDescription());
                }
            };
        }
    }

    // ---- Evaluation -----------------------------------------------------------------------------

    @Nonnull
    private static Object apply(@Nonnull String op, @Nullable Object a, @Nullable Object b) {
        return switch (op) {
            case "==" -> equal(a, b);
            case "!=" -> !equal(a, b);
            case "contains" -> a != null && b != null && string(a).contains(string(b));
            case "startsWith" -> a != null && b != null && string(a).startsWith(string(b));
            case "endsWith" -> a != null && b != null && string(a).endsWith(string(b));
            case "in" -> in(a, b);
            case "<", ">", "<=", ">=" -> compare(op, a, b);
            case "+" ->
                    a instanceof String x && b instanceof String y ? x + y : arithmetic(op, a, b);
            default -> arithmetic(op, a, b);
        };
    }

    private static boolean in(@Nullable Object needle, @Nullable Object haystack) {
        return switch (haystack) {
            case null -> false;
            case List<?> items -> items.stream().anyMatch(item -> equal(item, needle));
            case Map<?, ?> map -> map.containsKey(needle);
            default ->
                    throw new EvaluationException(
                            "operator in not defined on " + typeName(haystack));
        };
    }

    private static boolean compare(@Nonnull String op, @Nullable Object a, @Nullable Object b) {
        // Compare integers directly to avoid losing precision in a floating-point conversion.
        int order;
        if (a instanceof String x && b instanceof String y) {
            order = x.compareTo(y);
        } else if (a instanceof Long x && b instanceof Long y) {
            order = Long.compare(x, y);
        } else if (isNumber(a) && isNumber(b)) {
            order = Double.compare(toDouble(a), toDouble(b));
        } else {
            throw new EvaluationException(
                    "invalid operation " + typeName(a) + " " + op + " " + typeName(b));
        }

        return switch (op) {
            case "<" -> order < 0;
            case ">" -> order > 0;
            case "<=" -> order <= 0;
            default -> order >= 0;
        };
    }

    @Nonnull
    private static Object arithmetic(@Nonnull String op, @Nullable Object a, @Nullable Object b) {
        if (!isNumber(a) || !isNumber(b)) {
            throw new EvaluationException(
                    "invalid operation " + typeName(a) + " " + op + " " + typeName(b));
        }

        // Division uses floating point, while remainder requires an integer divisor.
        if (op.equals("/")) {
            return toDouble(a) / toDouble(b);
        }
        if (op.equals("%")) {
            long divisor = toLong(b);
            if (divisor == 0) {
                throw new EvaluationException("integer divide by zero");
            }
            return toLong(a) % divisor;
        }

        // Preserve integer arithmetic when both operands are integers.
        if (a instanceof Long x && b instanceof Long y) {
            return switch (op) {
                case "+" -> x + y;
                case "-" -> x - y;
                default -> x * y;
            };
        }

        double x = toDouble(a);
        double y = toDouble(b);
        return switch (op) {
            case "+" -> x + y;
            case "-" -> x - y;
            default -> x * y;
        };
    }

    @Nonnull
    private static Object negate(@Nullable Object value, boolean minus) {
        if (!isNumber(value)) {
            throw new EvaluationException("invalid operation on " + typeName(value));
        }

        if (!minus) {
            return value;
        }
        return value instanceof Long l ? (Object) (-l) : (Object) (-toDouble(value));
    }

    /** Expr's runtime.Fetch. A string index yields a byte. */
    @Nullable private static Object member(@Nullable Object target, @Nullable Object key) {
        if (target instanceof Map<?, ?> map) {
            return map.get(key);
        }
        if (target instanceof String s) {
            return (long) s.charAt(index(key, s.length()));
        }
        if (target instanceof List<?> items) {
            return items.get(index(key, items.size()));
        }
        throw new EvaluationException("cannot fetch " + key + " from " + typeName(target));
    }

    private static int index(@Nullable Object key, int length) {
        // Negative indexes count back from the end of the sequence.
        long i = toLong(key);
        if (i < 0) {
            i += length;
        }

        if (i < 0 || i >= length) {
            throw new EvaluationException("index out of range: " + i + " (length " + length + ")");
        }

        return (int) i;
    }

    /** Expr's runtime.Slice: negative bounds count from the end, and both are clamped to range. */
    @Nonnull
    private static Node slice(@Nonnull Node target, @Nullable Node from, @Nullable Node to) {
        return scope -> {
            // String bounds use byte offsets and list bounds use element positions.
            Object value = target.eval(scope);
            int length;
            if (value instanceof String s) {
                length = s.length();
            } else if (value instanceof List<?> items) {
                length = items.size();
            } else {
                throw new EvaluationException("cannot slice " + typeName(value));
            }

            // Resolve negative bounds from the end and clamp reversed slices to an empty range.
            long a = from == null ? 0 : toLong(from.eval(scope));
            long b = to == null ? length : toLong(to.eval(scope));
            int end = Math.clamp(b < 0 ? length + b : b, 0, length);
            int start = Math.clamp(a < 0 ? length + a : a, 0, end);

            return value instanceof String s
                    ? s.substring(start, end)
                    : new ArrayList<>(((List<?>) value).subList(start, end));
        };
    }

    /** Expr's string length is utf8.RuneCountInString, even for a slice ending mid-rune. */
    static long length(@Nullable Object value) {
        if (value instanceof String s) {
            // Count runes, consuming one byte for each invalid encoding.
            int count = 0;
            for (int i = 0; i < s.length(); i += Math.max(1, runeWidth(s, i))) {
                count++;
            }
            return count;
        }

        if (value instanceof List<?> items) {
            return items.size();
        }
        if (value instanceof Map<?, ?> map) {
            return map.size();
        }
        throw new EvaluationException("invalid argument for len: " + typeName(value));
    }

    @Nullable private static Object builtin(@Nonnull String name, @Nonnull List<Object> args) {
        return switch (name) {
            case "len" -> length(argument(args, 0, name));
            case "lower" -> lowerCase(string(argument(args, 0, name)));
            case "upper" -> upperCase(string(argument(args, 0, name)));
            case "split" -> split(string(argument(args, 0, name)), string(argument(args, 1, name)));
            case "replace" ->
                    replace(
                            string(argument(args, 0, name)),
                            string(argument(args, 1, name)),
                            string(argument(args, 2, name)),
                            args.size() > 3 ? toLong(args.get(3)) : -1);
            case "join" -> {
                List<String> parts = new ArrayList<>();
                for (Object item : list(argument(args, 0, name))) {
                    parts.add(string(item));
                }
                yield String.join(args.size() > 1 ? string(args.get(1)) : "", parts);
            }
            case "repeat" -> {
                long n = toLong(argument(args, 1, name));
                if (n < 0 || n > 1_000_000) {
                    throw new EvaluationException("invalid argument for repeat");
                }
                yield string(args.getFirst()).repeat((int) n);
            }
            case "min", "max" -> {
                Object best = null;
                for (Object value : args) {
                    if (!isNumber(value)) {
                        throw new EvaluationException("invalid argument for " + name);
                    }
                    if (best == null || compare(name.equals("min") ? "<" : ">", value, best)) {
                        best = value;
                    }
                }
                yield best;
            }
            case "fromBase64" -> fromBase64(string(argument(args, 0, name)));
            default -> throw new EvaluationException("unknown function " + name);
        };
    }

    @Nullable private static Object argument(@Nonnull List<Object> args, int index, @Nonnull String name) {
        if (index >= args.size()) {
            throw new EvaluationException("not enough arguments for " + name);
        }
        return args.get(index);
    }

    /** Go's base64.StdEncoding.DecodeString: padding is required, and line breaks are ignored. */
    @Nonnull
    private static String fromBase64(@Nonnull String encoded) {
        // Ignore line breaks but require complete groups of four base64 characters.
        String stripped = encoded.replace("\r", "").replace("\n", "");
        if (stripped.length() % 4 != 0) {
            throw new EvaluationException("illegal base64 data");
        }

        // Preserve arbitrary decoded bytes, including invalid UTF-8.
        try {
            return new String(Base64.getDecoder().decode(stripped), StandardCharsets.ISO_8859_1);
        } catch (IllegalArgumentException e) {
            throw new EvaluationException("illegal base64 data");
        }
    }

    /** Go's strings.Split. An empty separator splits after each UTF-8 sequence. */
    @Nonnull
    private static List<Object> split(@Nonnull String s, @Nonnull String separator) {
        List<Object> parts = new ArrayList<>();
        if (separator.isEmpty()) {
            // An empty separator splits on rune boundaries.
            for (int i = 0; i < s.length(); ) {
                int width = Math.max(1, runeWidth(s, i));
                parts.add(s.substring(i, i + width));
                i += width;
            }
            return parts;
        }

        // Advance past each whole separator and retain any trailing empty field.
        int start = 0;
        for (int i = s.indexOf(separator); i >= 0; i = s.indexOf(separator, start)) {
            parts.add(s.substring(start, i));
            start = i + separator.length();
        }

        parts.add(s.substring(start));
        return parts;
    }

    /** Go's strings.Replace. A negative count replaces every occurrence. */
    @Nonnull
    private static String replace(
            @Nonnull String s, @Nonnull String old, @Nonnull String replacement, long count) {
        if (count == 0 || old.equals(replacement)) {
            return s;
        }

        StringBuilder out = new StringBuilder();
        long done = 0;
        if (old.isEmpty()) {
            // Go inserts the replacement before each UTF-8 sequence and at the end.
            for (Object c : split(s, "")) {
                if (count < 0 || done < count) {
                    out.append(replacement);
                    done++;
                }
                out.append((String) c);
            }
            if (count < 0 || done < count) {
                out.append(replacement);
            }
            return out.toString();
        }

        // Replace nonoverlapping matches up to the requested count.
        int start = 0;
        for (int i = s.indexOf(old);
                i >= 0 && (count < 0 || done < count);
                i = s.indexOf(old, start)) {
            out.append(s, start, i).append(replacement);
            start = i + old.length();
            done++;
        }

        return out.append(s, start, s.length()).toString();
    }

    private static boolean truth(@Nullable Object value) {
        if (value instanceof Boolean b) {
            return b;
        }
        throw new EvaluationException("expected bool, got " + typeName(value));
    }

    @Nonnull
    static String string(@Nullable Object value) {
        if (value instanceof String s) {
            return s;
        }
        throw new EvaluationException("expected string, got " + typeName(value));
    }

    @Nonnull
    private static List<?> list(@Nullable Object value) {
        if (value instanceof List<?> items) {
            return items;
        }
        throw new EvaluationException("expected array, got " + typeName(value));
    }

    private static boolean isNumber(@Nullable Object value) {
        return value instanceof Long || value instanceof Double;
    }

    private static double toDouble(@Nullable Object value) {
        if (value instanceof Long l) {
            return l;
        }
        if (value instanceof Double d) {
            return d;
        }
        throw new EvaluationException("expected number, got " + typeName(value));
    }

    private static long toLong(@Nullable Object value) {
        if (value instanceof Long l) {
            return l;
        }
        if (value instanceof Double d) {
            return d.longValue();
        }
        throw new EvaluationException("expected int, got " + typeName(value));
    }

    private static boolean equal(@Nullable Object a, @Nullable Object b) {
        // Preserve the full integer range when both operands are integral.
        if (a instanceof Long x && b instanceof Long y) {
            return x.longValue() == y.longValue();
        }
        if (isNumber(a) && isNumber(b)) {
            return toDouble(a) == toDouble(b);
        }

        return Objects.equals(a, b);
    }

    @Nonnull
    private static String typeName(@Nullable Object value) {
        return value == null ? "nil" : value.getClass().getSimpleName();
    }
}
