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

import static org.junit.jupiter.api.Assertions.*;

import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.pqca.scan.file.detect.credentials.Expression.EvaluationException;
import org.pqca.scan.file.detect.credentials.Expression.SyntaxException;

class ExpressionTest {
    private static boolean test(String source, Map<String, Object> values) {
        return Expression.parse(source, Set.of(), values.keySet()).test(values, Map.of());
    }

    private static boolean test(String source) {
        return Expression.parse(source).test(Map.of(), Map.of());
    }

    @Test
    void operatorsBindAsInExpr() {
        assertTrue(test("true || false && false"));
        assertFalse(test("(true || false) && false"));
        assertTrue(test("!false && 1 + 2 * 3 == 7"));
        assertTrue(test("1 < 2 < 3"));
        assertFalse(test("1 < 3 < 2"));
        assertTrue(test("not (1 == 2)"));
        assertTrue(test("\"abc\" not contains \"x\""));
    }

    @Test
    void numbersFollowGo() {
        assertTrue(test("7 / 2 == 3.5"));
        assertTrue(test("7 % 4 == 3"));
        assertTrue(test("-(1) == -1 && 1_000 == 1000 && 0x10 == 16"));
        assertTrue(test("2.5 >= 2"));
        assertTrue(test("1e+2 == 100 && 1E-1 == 0.1 && 0x1e-1 == 29"));
        assertThrows(SyntaxException.class, () -> Expression.parse("1e+ == 1"));
        assertThrows(EvaluationException.class, () -> test("1 % 0 == 0"));
    }

    @Test
    void letBindsInOrderAndTernariesChoose() {
        assertTrue(test("let a = 2; let b = a * 3; b == 6"));
        assertTrue(test("let s = \"x\"; s == \"x\" ? true : false"));
        assertTrue(test("(let x = 1; x) + (let x = 2; x) == 3"));
        assertThrows(
                SyntaxException.class, () -> Expression.parse("let x = 1; let x = x + 1; x == 2"));
        assertThrows(SyntaxException.class, () -> Expression.parse("let x = x; x == 1"));
        assertThrows(SyntaxException.class, () -> Expression.parse("true || unknown == 1"));
        assertThrows(SyntaxException.class, () -> Expression.parse("(let x = 1; x) == x"));
    }

    @Test
    void stringsIndexAndSliceByUtf8ByteButLenCountsRunes() {
        // "é" is two bytes in UTF-8, so the slice from byte 2 starts at "x".
        Map<String, Object> values = Map.of("s", Expression.bytes("éx"));
        assertTrue(test("len(s) == 2 && s[:len(s)] == 'é'", values));
        assertTrue(test("len('a🙂中') == 3"));

        // Neither truncated sequence is valid, so each remaining byte counts separately.
        assertTrue(test("len('🙂'[:3]) == 3 && len('🙂'[1:]) == 3"));
        assertTrue(test("s[2:] == \"x\"", values));
        assertTrue(test("s[-1:] == \"x\"", values));

        // Expr clamps slice bounds into range.
        assertTrue(test("s[1:100] == s[1:] && s[5:2] == \"\"", values));
        assertTrue(test("s[2] == 120", values));
        assertThrows(EvaluationException.class, () -> test("s[3] == 0", values));
    }

    @Test
    void memberAccessReadsMapsAndMissingKeysAreNil() {
        Map<String, Object> values = Map.of("finding", Map.of("secret", "abc"));
        assertTrue(test("finding[\"secret\"] == \"abc\" && finding.secret == \"abc\"", values));
        assertTrue(test("finding[\"missing\"] == nil", values));
        assertTrue(test("(finding?.missing ?? \"d\") == \"d\"", values));
    }

    @Test
    void builtinsFollowGo() {
        assertTrue(test("split(\"a,b,,c\", \",\") == [\"a\", \"b\", \"\", \"c\"]"));
        assertTrue(test("join(split(\"a.b\", \".\"), \"-\") == \"a-b\""));
        assertTrue(test("replace(\"aaa\", \"a\", \"b\", 2) == \"bba\""));
        assertTrue(test("replace(\"aaa\", \"a\", \"b\") == \"bbb\""));
        assertTrue(test("lower(\"ABC\") == \"abc\" && upper(\"abc\") == \"ABC\""));
        assertTrue(test("repeat(\"=\", 3) == \"===\""));
        assertTrue(test("max(1, 3, 2) == 3 && min(2.5, 1) == 1"));
        assertTrue(test("fromBase64(\"aGk=\") == \"hi\""));

        // Go's standard encoding requires padding.
        assertThrows(EvaluationException.class, () -> test("fromBase64(\"aGk\") == \"hi\""));
        assertTrue(test("\"a-b\" in map([\"a\"], {# + \"-b\"})"));
    }

    @Test
    void stringOperatorsAndMatches() {
        assertTrue(test("\"secret\" startsWith \"sec\" && \"secret\" endsWith \"ret\""));
        assertTrue(test("\"secret\" contains \"cre\""));
        assertTrue(test("\"key-42\" matches '^key-[0-9]+$'"));
        assertFalse(test("nil matches 'x'"));
        assertTrue(test("\"b\" in [\"a\", \"b\"]"));
    }

    @Test
    void literalsUseExprEscapes() {
        assertTrue(test("\"a\\tb\" == 'a\\tb'"));
        assertTrue(test("\"\\x41\\u0042\\101\" == \"ABA\""));

        // A raw string keeps backslashes; a doubled backtick stands for one.
        assertTrue(test("len(`a\\b`) == 3 && `a``b` == \"a`b\""));
        assertTrue(test("[1, 2,] == [1, 2]"));
    }

    @Test
    void commentsAreSkipped() {
        assertTrue(test("// leading\ntrue /* inline */ && true // trailing"));
    }

    @Test
    void callerFunctionsReceiveEvaluatedArguments() {
        Expression expression =
                Expression.parse("twice(\"ab\") == \"abab\"", Set.of("twice"), Set.of());

        assertTrue(
                expression.test(
                        Map.of(), Map.of("twice", args -> ((String) args.getFirst()).repeat(2))));
    }

    @Test
    void unsupportedSyntaxIsRejectedWhenParsing() {
        assertThrows(SyntaxException.class, () -> Expression.parse("{a: 1}.a == 1"));
        assertThrows(SyntaxException.class, () -> Expression.parse("1 | f"));
        assertThrows(SyntaxException.class, () -> Expression.parse("\"x\" matches '['"));
        assertThrows(SyntaxException.class, () -> Expression.parse("\"unterminated"));
        assertThrows(SyntaxException.class, () -> Expression.parse("1 ?? 2 + 3"));

        // An unknown function fails when parsing, not when the filter runs.
        assertThrows(SyntaxException.class, () -> Expression.parse("twice(1) == 2"));
        assertThrows(SyntaxException.class, () -> Expression.parse("any([1], {# > 0})"));
    }

    @Test
    void aNonBooleanResultIsAnError() {
        assertThrows(EvaluationException.class, () -> test("1 + 1"));
        assertThrows(EvaluationException.class, () -> test("1 && true"));
    }

    @Test
    void goBytesRoundTripAndInvalidSequencesBecomeReplacementCharacters() {
        String text = "pässwörd ✓";
        assertEquals(text, Expression.text(Expression.bytes(text)));

        // A slice can cut a UTF-8 sequence apart, as Go's can.
        String cut = Expression.bytes("ä").substring(0, 1);
        assertEquals("\uFFFD", Expression.text(cut));
    }
}
