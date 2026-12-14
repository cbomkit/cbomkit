package org.cbomkit.cli;

import static org.junit.jupiter.api.Assertions.*;

import jakarta.annotation.Nonnull;

import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.INode;

import org.cbomkit.cli.detect.Findings;
import org.cbomkit.cli.detect.credentials.CredentialDetector;
import org.cbomkit.cli.files.FileContent;
import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.regex.Pattern;

class SecretSifterIT {
    @Nonnull private static final Path SECRETS = PackagedCliIT.FILE_FIXTURES.resolve("secrets");

    @Nonnull
    private static List<Credential> credentials(@Nonnull String path, @Nonnull String text) {
        return credentials(path, text, new Findings());
    }

    @Nonnull
    private static List<Credential> credentials(
            @Nonnull String path, @Nonnull String text, @Nonnull Findings findings) {
        new CredentialDetector().detect(FileContent.ofText(path, text), findings);
        List<Credential> credentials = new ArrayList<>();
        for (INode node : findings.nodes()) {
            if (node instanceof Credential credential) {
                credentials.add(credential);
            }
        }
        return credentials;
    }

    @Test
    void pinnedEngineRetainsSevenFileCoverageBaseline() throws Exception {
        // Record only the credential type and physical line from each public fixture.
        var hits = new ArrayList<String>();
        try (var files = Files.walk(SECRETS)) {
            var fixtures = files.filter(Files::isRegularFile).toList();
            assertEquals(7, fixtures.size());
            for (Path file : fixtures) {
                String path =
                        SECRETS.relativize(file)
                                .toString()
                                .replace(file.getFileSystem().getSeparator(), "/");
                for (Credential hit : credentials(path, Files.readString(file))) {
                    hits.add(
                            path + ":" + hit.getDetectionContext().lineNumber() + " " + hit.asString());
                }
            }
        }

        // Retain duplicate rules when comparing a future engine release. The Square pattern also
        // matches inside the OpenSSH key body, which the private-key match already covers.
        assertEquals(
                List.of(
                        "jwt/test_jwt.txt:1 JSON Web Token (JWT)",
                        "jwt/test_jwt.txt:2 JSON Web Token (JWT)",
                        "rsa/ssh_rsa:1 PEM Private Key",
                        "vendors/sendgrid.py:1 Secret in Key-Value Pair",
                        "vendors/sendgrid.py:1 SendGrid API Key"),
                hits.stream().sorted().toList());
    }

    @Test
    void structuredFindingUsesTheValueLineAndAStaticType() throws Exception {
        // A dynamic field name can contain the same token as the value on the next line.
        String line = Files.readAllLines(SECRETS.resolve("jwt/test_jwt.txt")).getFirst();
        var match = Pattern.compile("eyJ[A-Za-z0-9._-]+").matcher(line);
        assertTrue(match.find());
        String token = match.group();
        String document =
                "{\n  \"" + token + "\": {\n    \"access_token\": \"" + token + "\"\n  }\n}\n";

        // The type comes from the rule table, never from the field name in the document.
        var findings = credentials("settings.json", document);
        assertTrue(
                findings.stream()
                        .anyMatch(
                                c ->
                                        c.asString().equals("Secret in JSON Value")
                                                && Objects.equals(
                                                        c.getDetectionContext().lineNumber(), 3)),
                findings::toString);
        for (Credential finding : findings) {
            assertFalse(finding.asString().contains(token));
        }
    }

    @Test
    void decodedKeyLinesAreNotReportedAgain() throws Exception {
        // The key detector owns lines 1 through 39 of the OpenSSH private key.
        Findings claimed = new Findings();
        claimed.claim(1, 39);
        String key = Files.readString(SECRETS.resolve("rsa/ssh_rsa"));
        assertEquals(List.of(), credentials("rsa/ssh_rsa", key, claimed));
    }
}
