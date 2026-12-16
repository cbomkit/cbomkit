package org.pqca.detect.credentials;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.dataformat.toml.TomlMapper;

import org.pqca.detect.credentials.Betterleaks.Finding;
import org.pqca.scan.ScanRequest.Confidence;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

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
        Betterleaks engine =
                rules(
                        """
                        [[rules]]
                        id = "example-token"
                        regex = '''(?i)example_token\\s*=\\s*"([a-z0-9]{31})"'''
                        confidence = "high"
                        keywords = ["EXAMPLE_token"]
                        """);
        String text = "first line\nexample_token = \"" + RANDOM + "\"\n";
        List<Finding> findings = engine.scan("a.txt", text);
        assertEquals(1, findings.size());
        Finding finding = findings.getFirst();
        assertEquals("example-token", finding.ruleId());
        assertEquals(2, finding.line());
        assertEquals(RANDOM, finding.secret());
        assertEquals(text.indexOf(RANDOM), finding.start());
        // Without the keyword, the rule does not run at all.
        assertEquals(List.of(), engine.scan("a.txt", "token = \"" + RANDOM + "\""));
    }

    @Test
    void filtersRejectMatchesAndCanLowerTheirConfidence() throws Exception {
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
        Betterleaks engine =
                rules(
                        """
                        [[rules]]
                        id = "example-token"
                        regex = '''tok=([A-Za-z0-9]+)'''
                        keywords = ["tok="]
                        filter = '''finding["secret"][100] == 0'''
                        """);
        var errors = new java.util.ArrayList<RuntimeException>();
        assertEquals(1, engine.scan("a.txt", "tok=" + RANDOM, errors::add).size());
        assertEquals(1, errors.size());
    }

    @Test
    void aMoreSpecificRuleSuppressesAGenericMatchOfTheSameSecret() throws Exception {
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
        Betterleaks keep =
                rules(
                        """
                        [[rules]]
                        id = "example-token"
                        regex = '''(?s)begin\\s+tok=([A-Za-z0-9]+)'''
                        keywords = ["tok="]
                        """);
        Finding finding = keep.scan("a.txt", text).getFirst();
        assertEquals(2, finding.line());
        assertEquals(RANDOM, finding.secret());
        assertEquals(text.getBytes(java.nio.charset.StandardCharsets.UTF_8).length - 1, finding.end());
    }

    @Test
    void unsupportedRulesAreListedWithTheirReason() throws Exception {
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
        assertEquals(
                Map.of(
                        "part", "reported only as part of another rule",
                        "pair", "needs another rule's match nearby",
                        "files", "matches a file name only",
                        "map-literal", "filter uses Expr beyond the supported subset"),
                engine.skipped());
        assertEquals(List.of("optional-part"), engine.ruleIds());
    }

    @Test
    void thePinnedRulesLoadAndRunAsBetterleaksRatesThem() {
        Betterleaks engine = Betterleaks.defaultRules();
        assertTrue(engine.ruleIds().size() >= 400, () -> engine.ruleIds().size() + " rules");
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
        assertEquals(41.0 / 7, Betterleaks.tokenRatio("this-is-a-long-readable-placeholder-value"), 1e-12);
    }
}
