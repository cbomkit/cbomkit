package org.cbomkit.cli;

import static org.junit.jupiter.api.Assertions.*;

import jakarta.annotation.Nonnull;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

class SecretSifterIT {
    @Nonnull private static final Path SECRETS = PackagedCliIT.FILE_FIXTURES.resolve("secrets");

    @Test
    void pinnedEngineRetainsSevenFileCoverageBaseline() throws Exception {
        // Record only the rule and physical line from each public fixture.
        var hits = new ArrayList<String>();
        try (var files = Files.walk(SECRETS)) {
            var fixtures = files.filter(Files::isRegularFile).toList();
            assertEquals(7, fixtures.size());
            for (Path file : fixtures) {
                String path =
                        SECRETS.relativize(file)
                                .toString()
                                .replace(file.getFileSystem().getSeparator(), "/");
                for (var hit : SecretSifterAdapter.scan(path, Files.readString(file))) {
                    hits.add(path + ":" + hit.line() + " " + hit.rule());
                }
            }
        }

        // Retain duplicate rules and known false positives when comparing a future engine release.
        assertEquals(
                List.of(
                        "jwt/test_jwt.txt:1 JWT_TOKEN_001", "jwt/test_jwt.txt:2 JWT_TOKEN_001",
                        "rsa/ssh_rsa:1 PEM_PRIVKEY_001", "rsa/ssh_rsa:11 SQUARE_KEY_001",
                        "vendors/sendgrid.py:1 GENERIC_KV",
                                "vendors/sendgrid.py:1 SENDGRID_KEY_001"),
                hits.stream().sorted().toList());
    }

    @Test
    void structuredFindingUsesTheValueLineAndStaticRuleId() throws Exception {
        // A dynamic field name can contain the same token as the value on the next line.
        String line = Files.readAllLines(SECRETS.resolve("jwt/test_jwt.txt")).getFirst();
        var match = Pattern.compile("eyJ[A-Za-z0-9._-]+").matcher(line);
        assertTrue(match.find());
        String token = match.group();
        String document =
                "{\n  \"" + token + "\": {\n    \"access_token\": \"" + token + "\"\n  }\n}\n";

        // The adapter retains the rule identifier and physical line for future credential nodes.
        var findings = SecretSifterAdapter.scan("settings.json", document);
        assertTrue(findings.contains(new SecretSifterAdapter.Finding("JSON_WALK", 3)));
        assertFalse(findings.toString().contains(token));
    }
}
