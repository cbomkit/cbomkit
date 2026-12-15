package org.pqca.files;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

class GlobTest {
    @Test
    void starsStayWithinASegmentAndDoublestarsSpanSegments() {
        assertTrue(Glob.matches("*.pem", "a.pem"));
        assertFalse(Glob.matches("*.pem", "a/b.pem"));
        assertTrue(Glob.matches("**/*.pem", "b.pem"));
        assertTrue(Glob.matches("**/*.pem", "a/b/c.pem"));
        assertTrue(Glob.matches("a/**/b", "a/b"));
        assertTrue(Glob.matches("a/**", "a"));
        assertFalse(Glob.matches("x?y", "x/y"));
    }

    @Test
    void aDoublestarInsideASegmentIsASingleStar() {
        // As in bash's globstar: path/to/**.txt matches path/to/*.txt.
        assertTrue(Glob.matches("a/**.txt", "a/c.txt"));
        assertFalse(Glob.matches("a/**.txt", "a/b/c.txt"));
        assertFalse(Glob.matches("a**", "ab/c"));
    }

    @Test
    void classesRangesAndNegations() {
        assertTrue(Glob.matches("[a-c]x", "bx"));
        assertFalse(Glob.matches("[a-z]", "A"));
        assertTrue(Glob.matches("[!a]", "b"));
        assertTrue(Glob.matches("[^a]", "b"));
        assertTrue(Glob.matches("[a-]", "-"));
        assertTrue(Glob.matches("[\\]]", "]"));
        // Unlike ?, a class can match a separator.
        assertTrue(Glob.matches("x[!b]y", "x/y"));
    }

    @Test
    void alternativesNestAndCanBeEmpty() {
        assertTrue(Glob.matches("{a,b}/x", "b/x"));
        assertTrue(Glob.matches("{a/b,c}/x", "a/b/x"));
        assertTrue(Glob.matches("{a,{b,c}}/x", "c/x"));
        assertTrue(Glob.matches("some{thing,}", "some"));
        assertTrue(Glob.matches("{a,b\\,c}", "b,c"));
    }

    @Test
    void escapesMatchLiterally() {
        assertTrue(Glob.matches("pages/\\[id\\]/x", "pages/[id]/x"));
        assertFalse(Glob.matches("pages/[id]/x", "pages/[id]/x"));
        assertTrue(Glob.matches("\\*", "*"));
        assertFalse(Glob.matches("\\*", "x"));
    }

    @Test
    void malformedPatternsAreRejectedAndMatchNothing() {
        for (String pattern : List.of("[", "a[", "[]", "[!]", "a\\", "a{", "a}", "{a,b")) {
            assertFalse(Glob.isValid(pattern), pattern);
            assertFalse(Glob.matches(pattern, pattern), pattern);
        }
    }

    @Test
    void matchesUnicodeOneCharacterAtATime() {
        Map<String, String> cases = Map.of("?", "é", "a?c", "a😀c", "[é]", "é");
        cases.forEach((pattern, path) -> assertTrue(Glob.matches(pattern, path), pattern));
    }
}
