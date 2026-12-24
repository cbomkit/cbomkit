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

import com.fasterxml.jackson.dataformat.toml.TomlMapper;
import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Credential;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FileContext;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.LineRange;
import org.pqca.scan.file.detect.credentials.Betterleaks.Finding;
import org.pqca.scan.file.detect.openssl.OpenSslConfigDetector;

class BetterleaksTest {
    // Synthetic values, assembled at runtime so the source holds no token-shaped literal.
    private static final String RANDOM = "q7Xk2Lm9Rt4Vb8Nz3Wc6Yp1Hd5Fj0Gs";

    private static Betterleaks rules(String toml) throws Exception {
        return Betterleaks.of(new TomlMapper().readTree(toml));
    }

    private static List<String> found(Betterleaks engine, String path, String text) {
        return engine.scan(path, text).stream()
                .map(f -> f.ruleId() + ":" + f.line() + ":" + f.confidence())
                .toList();
    }

    @Test
    void keywordsSelectRulesAndTheValueGroupIsTheSecret() throws Exception {
        // Give the keyword and the secret capture different roles in the same rule.
        Betterleaks engine =
                rules(
                        """
                        [[rules]]
                        id = "example-token"
                        regex = '''(?i)example_token\\s*=\\s*"([a-z0-9]{31})"'''
                        confidence = "high"
                        keywords = ["EXAMPLE_token"]
                        """);

        // Check the captured value and its location on the second line.
        String text = "first line\nexample_token = \"" + RANDOM + "\"\n";
        List<Finding> findings = engine.scan("a.txt", text);
        assertEquals(1, findings.size());
        Finding finding = findings.getFirst();
        assertEquals("example-token", finding.ruleId());
        assertEquals(2, finding.line());
        assertEquals(RANDOM, finding.secret());
        assertFalse(finding.toString().contains(RANDOM));
        assertEquals(text.indexOf(RANDOM), finding.start());

        // Without the keyword, the rule does not run at all.
        assertEquals(List.of(), engine.scan("a.txt", "token = \"" + RANDOM + "\""));
    }

    @Test
    void filtersRejectMatchesAndCanLowerTheirConfidence() throws Exception {
        // Combine a global exclusion with a rule-specific confidence adjustment.
        Betterleaks engine =
                rules(
                        """
                        filter = '''matchesAny(finding["secret"], [`^x+$`])'''

                        [[rules]]
                        id = "example-token"
                        regex = '''tok=([A-Za-z0-9]+)'''
                        confidence = "high"
                        keywords = ["tok="]
                        filter = '''
                        let _ = setConfidence(attributes["path"] endsWith ".md" ? "low" : "high");
                        entropy(finding["secret"]) <= 3.0
                        '''
                        """);

        String text = "tok=" + RANDOM + "\ntok=xxxxxxxx\ntok=aaaabbbb\n";

        // The global filter drops the placeholder and the rule filter the low-entropy value.
        assertEquals(List.of("example-token:1:HIGH"), found(engine, "a.txt", text));
        assertEquals(List.of("example-token:1:LOW"), found(engine, "README.md", text));
    }

    @Test
    void aFilterThatFailsKeepsTheMatchAsBetterleaksDoes() throws Exception {
        // Force a filter error by reading past the captured value.
        Betterleaks engine =
                rules(
                        """
                        [[rules]]
                        id = "example-token"
                        regex = '''tok=([A-Za-z0-9]+)'''
                        keywords = ["tok="]
                        filter = '''finding["secret"][100] == 0'''
                        """);

        // The caller should receive the error and keep the finding.
        var errors = new java.util.ArrayList<RuntimeException>();
        assertEquals(1, engine.scan("a.txt", "tok=" + RANDOM, Confidence.LOW, errors::add).size());
        assertEquals(1, errors.size());
    }

    @Test
    void onlyFindingsAtOrAboveTheMinimumCanSuppressOthers() {
        // Start with a low-confidence password match that masks a more general rule.
        Betterleaks engine = Betterleaks.defaultRules();
        String text = "my_token.auth_password = \"" + RANDOM.substring(0, 20) + "\"\n";
        assertEquals(List.of("generic-password:1:LOW"), found(engine, "app.conf", text));

        // Raising the minimum should let the API key rule report the same value.
        List<Finding> medium = engine.scan("app.conf", text, Confidence.MEDIUM);
        assertEquals(List.of("generic-api-key"), medium.stream().map(Finding::ruleId).toList());
        assertEquals(Confidence.MEDIUM, medium.getFirst().confidence());
        assertTrue(engine.scan("app.conf", text, Confidence.HIGH).isEmpty());
    }

    @Test
    void passwordContextUsesRuneCountAsAnExplicitByteSliceBound() {
        Betterleaks engine = Betterleaks.defaultRules();
        String settings =
                "\npassword = \""
                        + RANDOM.substring(0, 20)
                        + "\"\nusername = \"svc_reports\"\nhost = \"db.internal\"\n";

        // With the multibyte prefix, len(raw) falls before the username and host in byte offsets.
        assertEquals(
                List.of("generic-password:2:MEDIUM"),
                found(engine, "app.conf", "# " + "ab".repeat(50) + settings));
        assertEquals(
                List.of("generic-password:2:LOW"),
                found(engine, "app.conf", "# " + "数据".repeat(50) + settings));
    }

    @Test
    void optionalAwsSecretSuppressesOnlyANearbyGenericFinding() {
        // Move the same generic credential across the AWS rule's line boundary.
        Betterleaks engine = Betterleaks.defaultRules();
        String token = "aws_access_key_id = " + "AK" + "IA" + "BCDEFGHIJK7253QZ";
        String value = RANDOM.substring(0, 20);
        String secret =
                "aws_secret_access_key = " + value + new StringBuilder(value).reverse() + "\n";

        assertEquals(
                List.of("aws-access-token:1:HIGH"),
                found(engine, "credentials", token + "\n".repeat(5) + secret));
        assertEquals(
                List.of("aws-access-token:1:HIGH", "generic-api-key:7:LOW"),
                found(engine, "credentials", token + "\n".repeat(6) + secret));
        assertEquals(List.of("generic-api-key:1:LOW"), found(engine, "credentials", secret));

        // Suppressing the generic hit must not expose its value to the next detector.
        FileContent config =
                FileContent.ofText("openssl.cnf", token + "\nCipherString = " + secret);
        FileContext context = new FileContext(config);
        new OpenSslConfigDetector().detect(config, context);
        new CredentialDetector(Confidence.LOW).detect(config, context);
        var nodes = context.evaluate();
        assertTrue(context.covered(2));
        assertEquals(1, nodes.size());
        assertEquals("aws-access-token", nodes.getFirst().asString());
    }

    @Test
    void multilineCredentialAndEarlierPartLeaveInterveningSettingsVisible() throws Exception {
        // Put a supporting value before the primary match, with a safe directive between them.
        Betterleaks engine =
                rules(
                        """
                        [[rules]]
                        id = "primary"
                        regex = 'primary\\s+CAfile = (\\w+)'
                        components = [{ id = "part", optional = true, within = "7L" }]

                        [[rules]]
                        id = "part"
                        regex = 'part\\s+CApath = (\\w+)'
                        skipReport = true
                        """);
        String text = "part\nCApath = first\nMinProtocol = TLSv1.3\nprimary\nCAfile = second\n";
        var file = FileContent.ofText("openssl.cnf", text);
        var finding = engine.scan(file.path(), text).getFirst();
        assertEquals(
                FindingLocation.ranges(LineRange.of(4, 5), LineRange.of(1, 2)), finding.location());

        // Only the primary produces evidence. Both full ranges are hidden from configuration.
        var context = new FileContext(file);
        new OpenSslConfigDetector().detect(file, context);
        context.addCredential(finding.ruleId(), finding.location());
        var nodes = context.evaluate();
        assertEquals(2, nodes.size());
        var credential = assertInstanceOf(Credential.class, nodes.getFirst());
        assertEquals(4, credential.getDetectionContext().lineNumber());
        for (int line = 1; line <= 5; line++) {
            assertEquals(line != 3, context.covered(line), "line " + line);
        }
        var config = assertInstanceOf(Configuration.class, nodes.getLast());
        assertEquals(
                List.of(new Configuration.Setting(List.of(), "MinProtocol", "TLSv1.3", 3)),
                config.getSettings());
    }

    @Test
    void leadingNewlinesDoNotShiftCoverageOffTheEndOfTheMatch() throws Exception {
        // Betterleaks locates the match before trimming its leading and trailing newlines.
        var engine =
                rules(
                        """
                        [[rules]]
                        id = "token"
                        regex = '\\n\\n(x)\\n'
                        """);

        // Preserve the reported line and include the actual value, leaving the next line alone.
        var match = engine.scan("input", "before\n\nx\nafter").getFirst();
        assertEquals(FindingLocation.lines(1, 3), match.location());
    }

    @Test
    void optionalPartUsesItsOwnFilterAndColumnWindowButNotTheMinimum() throws Exception {
        // Give the supporting rule its own filter and a limited search window.
        Betterleaks engine =
                rules(
                        """
                        [[rules]]
                        id = "primary"
                        regex = 'token'
                        components = [{ id = "part", optional = true, within = "7L,200C" }]

                        [[rules]]
                        id = "part"
                        regex = 'id=(\\w+)'
                        skipReport = true
                        confidence = "low"
                        filter = 'finding.secret == "ignore"'

                        [[rules]]
                        id = "generic"
                        regex = 'id=(\\w+)'
                        specificity = -100
                        """);

        // Check which parts survive with the primary threshold set to high.
        String text =
                "token\n" + " ".repeat(204) + "id=near\n" + " ".repeat(205) + "id=far\nid=ignore\n";
        var matches = engine.scan("f", text, Confidence.HIGH);
        assertEquals(List.of(1, 3, 4), matches.stream().map(Finding::line).toList());
        assertEquals(List.of("generic:1:HIGH"), found(engine, "f", "id=alone"));
    }

    @Test
    void missingAttributesHaveTheStringZeroValueAndUnknownNamesFailAtLoadTime() throws Exception {
        // Load rules that distinguish missing attributes from unknown names.
        Betterleaks engine =
                rules(
                        """
                        prefilter = 'attributes.branch != ""'
                        [[rules]]
                        id = "valid"
                        regex = 'tok'
                        filter = '''
                        attributes["missing"] != "" || "missing" in attributes
                          || finding.missing != nil
                        '''
                        [[rules]]
                        id = "typo"
                        regex = 'tok'
                        filter = 'findng.secret == "tok"'
                        """);

        assertEquals(List.of("valid:1:HIGH"), found(engine, "f", "tok"));
        assertTrue(engine.skipped().containsKey("typo"));
        assertThrows(Expression.SyntaxException.class, () -> rules("prefilter = 'finding != nil'"));
    }

    @Test
    void aLiteralInsideAWordIsNotAWordBoundaryMatch() throws Exception {
        // The prefix search can find both tokens, but only the second starts at a boundary.
        Betterleaks engine =
                rules(
                        """
                        [[rules]]
                        id = "example"
                        regex = '\\b(tok_[a-z]+)'
                        """);

        assertEquals(List.of("example:2:HIGH"), found(engine, "f", "not_tok_one\n=tok_two\n"));
    }

    @Test
    void aMoreSpecificRuleSuppressesAGenericMatchOfTheSameSecret() throws Exception {
        // Allow both rules to capture the same vendor token.
        Betterleaks engine =
                rules(
                        """
                        [[rules]]
                        id = "generic"
                        regex = '''key\\s*=\\s*([A-Za-z0-9_]+)'''
                        specificity = -100
                        keywords = ["key"]

                        [[rules]]
                        id = "vendor"
                        regex = '''(vnd_[A-Za-z0-9]+)'''
                        keywords = ["vnd_"]
                        """);

        assertEquals(List.of("vendor:1:HIGH"), found(engine, "a.txt", "key = vnd_" + RANDOM));
        assertEquals(List.of("generic:1:HIGH"), found(engine, "a.txt", "key = other" + RANDOM));
    }

    @Test
    void prefilterAndAllowCommentsSkipText() throws Exception {
        // Exclude lockfiles before applying a rule that also honors inline allow comments.
        Betterleaks engine =
                rules(
                        """
                        prefilter = '''matchesAny(attributes["path"], [`(?:^|/)package-lock\\.json$`])'''

                        [[rules]]
                        id = "example-token"
                        regex = '''tok=([A-Za-z0-9]+)'''
                        keywords = ["tok="]
                        """);

        assertEquals(List.of(), engine.scan("web/package-lock.json", "tok=" + RANDOM));
        assertEquals(List.of(), engine.scan("a.txt", "tok=" + RANDOM + " # betterleaks:allow"));
        assertEquals(1, engine.scan("a.txt", "tok=" + RANDOM).size());
    }

    @Test
    void offsetsCountUtf8BytesAndLinesStartAtTheMatch() throws Exception {
        // "ä" is two bytes, so the match starts at byte 3. The filter slices the text there and
        // rejects the match only if both count bytes, as Go's do.
        Betterleaks engine =
                rules(
                        """
                        [[rules]]
                        id = "example-token"
                        regex = '''(?s)begin\\s+tok=([A-Za-z0-9]+)'''
                        keywords = ["tok="]
                        filter = '''finding["fragment_raw"][finding["match_start_idx"]:finding["match_start_idx"] + 5] == "begin"'''
                        """);

        String text = "ä\nbegin\ntok=" + RANDOM + "\n";
        assertEquals(List.of(), engine.scan("a.txt", text));

        // Remove the rejecting filter to check the reported position of the same match.
        Betterleaks keep =
                rules(
                        """
                        [[rules]]
                        id = "example-token"
                        regex = '''(?s)begin\\s+tok=([A-Za-z0-9]+)'''
                        keywords = ["tok="]
                        """);

        Finding finding = keep.scan("a.txt", text).getFirst();
        assertEquals(FindingLocation.lines(2, 3), finding.location());
        assertEquals(RANDOM, finding.secret());
        assertEquals(
                text.getBytes(java.nio.charset.StandardCharsets.UTF_8).length - 1, finding.end());
    }

    @Test
    void filterLineBoundsStopAtEitherCrOrLfButOnlyLfAdvancesTheLineNumber() throws Exception {
        // Check the filter's view of each line against both kinds of line break.
        Betterleaks engine =
                rules(
                        """
                        [[rules]]
                        id = "token"
                        regex = 'tok=([ABC])'
                        filter = '''
                        let start = finding.match_line_start_idx;
                        let end = finding.match_line_end_idx;
                        !((finding.secret == "A" && start == 4 && end == 11)
                          || (finding.secret == "B" && start == 15 && end == 21)
                          || (finding.secret == "C" && start == 24 && end == 29))
                        '''
                        """);

        // Compare finding line numbers across CRLF, standalone CR and LF.
        String text = "ä\r\n+tok=A-\r\nx\rtok=B!\ry\ntok=C";
        var matches = engine.scan("a.txt", text);
        assertEquals(List.of(2, 3, 4), matches.stream().map(Finding::line).toList());
    }

    @Test
    void lfOnlyFilesUseTheNearestLineBoundariesEvenWithManyRejectedMatches() throws Exception {
        // Derive the entire line from the byte offsets supplied to the filter.
        Betterleaks engine =
                rules(
                        """
                        [[rules]]
                        id = "token"
                        regex = 'tok'
                        filter = '''
                        let start = finding.match_line_start_idx;
                        finding.fragment_raw[start:finding.match_line_end_idx] == "drop tok"
                        '''
                        """);

        // Isolate one accepted line between two long runs of rejected matches.
        String text = "drop tok\n".repeat(4096) + "keep tok\n" + "drop tok\n".repeat(4096);
        assertEquals(List.of("token:4097:HIGH"), found(engine, "a.txt", text));
    }

    @Test
    void unsupportedRulesAreListedWithTheirReason() throws Exception {
        // Include a separate example for each reason a rule cannot run.
        Betterleaks engine =
                rules(
                        """
                        [[rules]]
                        id = "part"
                        regex = '''x'''
                        skipReport = true

                        [[rules]]
                        id = "pair"
                        regex = '''y'''
                        components = [{ id = "part", within = "5L" }]

                        [[rules]]
                        id = "files"
                        path = '''\\.p12$'''

                        [[rules]]
                        id = "map-literal"
                        regex = '''z'''
                        filter = '''{a: 1}.a == 1'''

                        [[rules]]
                        id = "optional-part"
                        regex = '''w'''
                        components = [{ id = "part", optional = true, within = "5L" }]
                        """);

        // Verify that skipped rules remain visible with their individual reasons.
        assertEquals(
                Map.of(
                        "pair", "needs another rule's match nearby",
                        "files", "matches a file name only",
                        "map-literal", "filter uses Expr beyond the supported subset"),
                engine.skipped());
        assertEquals(List.of("optional-part", "part"), engine.ruleIds());
    }

    @Test
    void thePinnedRulesLoadAndRunAsBetterleaksRatesThem() {
        Betterleaks engine = Betterleaks.defaultRules();
        assertEquals(418, engine.ruleIds().size());
        assertTrue(engine.ruleIds().contains("generic-password"));
        assertTrue(engine.ruleIds().contains("generic-api-key"));

        // A JWT whose parts are synthetic but shaped like base64url-encoded JSON.
        String jwt = "eyJ" + RANDOM.substring(0, 20) + ".eyJ" + RANDOM.substring(8) + "." + RANDOM;
        List<Finding> findings = engine.scan("config.env", "TOKEN=" + jwt + "\n");
        assertEquals(List.of("jwt"), findings.stream().map(Finding::ruleId).toList());
        assertEquals(Confidence.HIGH, findings.getFirst().confidence());
    }

    @Test
    void entropyAndTokenRatioMatchBetterleaks() {
        assertEquals(0, Betterleaks.entropy(""));
        assertEquals(0, Betterleaks.entropy("aaaa"));
        assertEquals(2, Betterleaks.entropy("abcd"), 1e-12);

        // Betterleaks' tokenizer tests: "MIGRATE_HELM_2TO3" is 9 cl100k_base tokens.
        assertEquals(17.0 / 9, Betterleaks.tokenRatio("MIGRATE_HELM_2TO3"), 1e-12);
        assertEquals(
                41.0 / 7,
                Betterleaks.tokenRatio("this-is-a-long-readable-placeholder-value"),
                1e-12);
    }
}
