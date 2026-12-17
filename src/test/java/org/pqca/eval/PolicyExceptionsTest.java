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
package org.pqca.eval;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;

class PolicyExceptionsTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final LocalDate DATE = LocalDate.of(2030, 1, 1);
    private static final Path EXAMPLE = Path.of("examples/migration.cdx.json");
    @TempDir Path temp;

    @Test
    void fingerprintsSurviveChangedReferencesAndExpiredApprovalsStopSuppressing() throws Exception {
        var policy =
                PolicyLoader.load(
                        Files.writeString(
                                temp.resolve("policy.yaml"),
                                """
                                name: keys
                                rule:
                                  aggregate:
                                    - condition: certificate.?ca.orValue(false) && certificate.curve == 'secp256r1'
                                      output: "{'rule':'ca-key', 'message':'Review CA key.'}"
                                    - condition: key.?curve.orValue('') == 'secp256r1'
                                      output: "{'rule':'key', 'message':'Review key.'}"
                                """));
        var exceptions =
                exceptions(
                        """
                        - rule: ca-key
                          certificateSha256: '%064d'
                          reason: Scheduled CA replacement
                          expires: 2030-01-02
                        - rule: key
                          publicKeySha256: '%064d'
                          reason: Pending rotation
                          expires: 2031-01-01
                        - rule: ca-key
                          path: 'other/*.pem'
                          reason: Different environment
                          expires: 2031-01-01
                        """
                                .formatted(1, 2));
        Path rescan =
                Files.writeString(
                        temp.resolve("rescan.json"),
                        Files.readString(EXAMPLE).replace("\"ca\"", "\"other-ref\""));
        var accepted = policy.evaluate(rescan, DATE, exceptions);
        assertTrue(accepted.passed());
        assertTrue(accepted.findings().isEmpty());
        assertEquals(
                List.of("accepted", "accepted", "unmatched"),
                accepted.exceptions().stream().map(Evaluation.ExceptionResult::status).toList());
        assertEquals("other-ref", accepted.exceptions().getFirst().matches().getFirst().ref());
        assertEquals("Scheduled CA replacement", accepted.exceptions().getFirst().reason());
        assertTrue(accepted.exceptions().getLast().matches().isEmpty());
        var expired = policy.evaluate(rescan, DATE.plusDays(1), exceptions);
        assertFalse(expired.passed());
        assertEquals("expired", expired.exceptions().getFirst().status());
        assertEquals(List.of("ca-key"), expired.findings().stream().map(Finding::rule).toList());
        assertTrue(EvaluationFormat.markdown.render(expired).contains("**expired**"));
        var sarif = JSON.readTree(EvaluationFormat.sarif.render(expired));
        assertEquals("expired", sarif.at("/runs/0/properties/exceptions/0/status").asText());
        assertEquals(1, sarif.at("/runs/0/results").size());
    }

    @Test
    void pathApprovalOnACelFindingLeavesOtherOccurrencesInAllFormats() throws Exception {
        var policy = PolicyLoader.load(Path.of("policies/no-md5.yaml"));
        var report = (ObjectNode) JSON.readTree(Path.of("examples/assessment.cdx.json").toFile());
        var evidence = (ObjectNode) report.at("/components/0/evidence");
        var occurrences = evidence.withArray("occurrences");
        occurrences.addObject().put("location", "other/a #1.java").put("line", 42);
        occurrences.addObject().put("location", "binary");
        var saved = Files.writeString(temp.resolve("report.json"), report.toString());
        var approvals =
                exceptions(
                        """
                        - {rule: md5, path: 'src/**/*.java', reason: Approved, expires: 2031-01-01}
                        """);
        var result = policy.evaluate(saved, DATE, approvals);
        assertFalse(result.passed());
        var accepted = result.exceptions().getFirst().matches().getFirst().occurrences();
        assertEquals(1, accepted.size());
        assertEquals("src/Hash.java", accepted.getFirst().get("location"));
        assertEquals(2, result.findings().getFirst().occurrences().size());

        var sarif = JSON.readTree(EvaluationFormat.sarif.render(result));
        assertEquals("2.1.0", sarif.get("version").asText());
        var alerts = sarif.at("/runs/0/results");
        assertEquals(2, alerts.size());
        assertEquals("md5", alerts.at("/0/ruleId").asText());
        assertEquals("error", alerts.at("/0/level").asText());
        var location = alerts.at("/0/locations/0/physicalLocation");
        assertEquals("other/a%20%231.java", location.at("/artifactLocation/uri").asText());
        assertEquals(42, location.at("/region/startLine").asInt());
        assertTrue(alerts.at("/1/locations/0/physicalLocation/region").isMissingNode());
        var markdown = EvaluationFormat.markdown.render(result);
        assertTrue(markdown.contains("### md5 — violation"));
        assertTrue(markdown.contains("other/a #1.java:42"));
        assertFalse(markdown.contains("src/Hash.java"));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "bom-ref: ca",
                "path: '[oops'",
                "certificateSha256: abc",
                "publicKeySha256: 123",
                "path: '*', certificateSha256: abc"
            })
    void rejectsUnstableAmbiguousAndMalformedApprovals(String selector) throws Exception {
        var policy = PolicyLoader.load(Path.of("policies/p256-ca-migration.yaml"));
        var approvals =
                exceptions(
                        "- {rule: ca-key, reason: review, expires: 2030-02-01, " + selector + "}");
        var error =
                assertThrows(IOException.class, () -> policy.evaluate(EXAMPLE, DATE, approvals));
        assertTrue(error.getMessage().contains("exceptions.yaml"));
    }

    @Test
    void requiresAnExplanationAndAValidExpiry() throws Exception {
        var policy = PolicyLoader.load(Path.of("policies/p256-ca-migration.yaml"));
        for (var fields :
                List.of(
                        "reason: pending",
                        "reason: '', expires: 2030-01-02",
                        "reason: pending, expires: 2030-02-29")) {
            var approvals = exceptions("- {rule: ca-key, path: '*', " + fields + "}");
            assertThrows(IOException.class, () -> policy.evaluate(EXAMPLE, DATE, approvals));
        }
    }

    private Path exceptions(String entries) throws IOException {
        return Files.writeString(temp.resolve("exceptions.yaml"), "exceptions:\n" + entries);
    }
}
