package org.cbomkit.cli.detect.credentials;

import static org.junit.jupiter.api.Assertions.*;

import org.cbomkit.cli.detect.credentials.SecretSifterEngine.Match;
import org.cbomkit.cli.files.FileContent;
import org.junit.jupiter.api.Test;

import java.util.Optional;

class MatchLocatorTest {
    private static Optional<Integer> line(String text, Match match) {
        return new MatchLocator(FileContent.ofText("a.json", text), text).line(match);
    }

    @Test
    void usesTheEngineLineForAMatchInTheFile() {
        assertEquals(Optional.of(7), line("x\n", new Match("RULE", "value", 7, true)));
    }

    @Test
    void locatesAJsonValueRatherThanAnIdenticalPropertyName() {
        String document = "{\n  \"token\": {\n    \"access\": \"token\"\n  }\n}\n";
        assertEquals(Optional.of(3), line(document, new Match("JSON_WALK", "token", 0, false)));
    }

    @Test
    void locatesAValueOfAnEmbeddedDocumentAtItsPhysicalLine() {
        String text = "line one\nline two\nsecret-value here\n";
        assertEquals(Optional.of(3), line(text, new Match("RULE", "secret-value", 0, false)));
    }

    @Test
    void aDecodedValueWithoutAPositionHasNoLine() {
        assertEquals(Optional.empty(), line("plain\n", new Match("RULE", "absent", 0, false)));
        assertEquals(Optional.empty(), line("plain\n", new Match("RULE", null, 0, false)));
    }
}
