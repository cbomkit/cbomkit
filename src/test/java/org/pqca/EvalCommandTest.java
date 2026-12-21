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
package org.pqca;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.CommandResult.run;
import static org.pqca.ScanReports.JSON;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.annotation.Nonnull;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EvalCommandTest {
    private static final Path MD5 = Path.of("policies/no-md5.yaml").toAbsolutePath();
    private static final Path EXAMPLE = Path.of("examples/assessment.cdx.json").toAbsolutePath();

    @Nonnull @TempDir Path temp;

    @Test
    void md5FailsAndSha256PassesWithTheSamePolicy() throws Exception {
        // The example contains one MD5 violation with source evidence.
        var result = evaluate(EXAMPLE, MD5, 3);
        assertFalse(result.required("passed").asBoolean());
        assertEquals("no-md5", result.required("policy").asText());
        assertEquals("1", result.required("version").asText());
        assertEquals(1, result.required("findings").size());

        // Check the finding against the component and the original source location.
        JsonNode finding = result.at("/findings/0");
        assertEquals("digest", finding.required("bom-ref").asText());
        assertEquals("md5", finding.required("rule").asText());
        assertEquals("violation", finding.required("severity").asText());
        assertTrue(finding.required("message").asText().contains("MD5"));
        assertEquals("src/Hash.java", finding.at("/occurrences/0/location").asText());
        assertEquals(7, finding.at("/occurrences/0/line").asInt());

        // Use the same policy with a SHA-256 component as a passing case.
        var sha =
                Files.writeString(
                        temp.resolve("sha.json"),
                        """
                        {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
                          {"type":"cryptographic-asset","bom-ref":"sha","name":"SHA-256",
                           "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"hash"}}}
                        ]}
                        """);

        var pass = evaluate(sha, MD5, 0);
        assertTrue(pass.required("passed").asBoolean());
        assertTrue(pass.required("findings").isEmpty());
    }

    @Test
    void errorsAreDistinctFromViolationsAndPublishNoPartialResult() throws Exception {
        // Missing arguments are usage errors before evaluation starts.
        assertTrue(run(0, "eval", "--help").out().contains("--policy"));
        run(2, "eval", EXAMPLE.toString());
        run(2, "eval", "--policy", MD5.toString());

        // An invalid report should identify the file and the missing field.
        var bad =
                Files.writeString(
                        temp.resolve("invalid.json"),
                        """
                        {"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"library"}]}
                        """);

        var invalid = run(1, "eval", bad.toString(), "--policy", MD5.toString());
        assertTrue(invalid.out().isEmpty());
        assertTrue(invalid.err().startsWith("[ERROR] "), invalid::err);
        assertTrue(
                invalid.err().contains("invalid.json") && invalid.err().contains("name"),
                invalid::err);

        // Fail a later rule after the first has already produced a finding.
        var policy =
                Files.writeString(
                        temp.resolve("broken.yaml"),
                        """
                        name: broken
                        rule:
                          match:
                            - condition: component.name == 'MD5'
                              output: "{'rule': 'first', 'message': 'Recorded'}"
                            - condition: component.missing == 'unexpected'
                              output: "{'rule': 'second', 'message': 'Unreachable'}"
                        """);

        // The failure must leave standard output empty.
        var failed = run(1, "eval", EXAMPLE.toString(), "--policy", policy.toString());
        assertTrue(failed.out().isEmpty());
        assertTrue(
                failed.err().contains("missing") && failed.err().contains("public-key@key"),
                failed::err);
        assertFalse(failed.err().contains("Exception"));
    }

    private JsonNode evaluate(Path report, Path policy, int exit) throws Exception {
        // Keep the report bytes for comparison after the command exits.
        byte[] before = Files.readAllBytes(report);
        var result = run(exit, "eval", report.toString(), "--policy", policy.toString());

        // Check that evaluation leaves the source report untouched.
        assertArrayEquals(before, Files.readAllBytes(report));
        assertTrue(result.err().isEmpty(), result::err);

        return JSON.readTree(result.out());
    }
}
