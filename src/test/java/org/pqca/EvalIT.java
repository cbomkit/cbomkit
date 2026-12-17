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
import static org.pqca.PackagedCliIT.*;

import jakarta.annotation.Nonnull;

import com.fasterxml.jackson.databind.JsonNode;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

class EvalIT {
    private static final Path MD5 = Path.of("policies/no-md5.yaml").toAbsolutePath();
    private static final Path QUANTUM = Path.of("policies/quantum_safe.yaml").toAbsolutePath();
    private static final Path EXAMPLE = Path.of("examples/assessment.cdx.json").toAbsolutePath();

    @Nonnull @TempDir Path temp;

    @Test
    void md5FailsAndSha256PassesWithTheSamePolicy() throws Exception {
        var result = evaluate(EXAMPLE, MD5, 3);
        assertFalse(result.required("passed").asBoolean());
        assertEquals("no-md5", result.required("policy").asText());
        assertEquals("1", result.required("version").asText());
        assertEquals(1, result.required("findings").size());
        JsonNode finding = result.at("/findings/0");
        assertEquals("digest", finding.required("bom-ref").asText());
        assertEquals("md5", finding.required("rule").asText());
        assertEquals("violation", finding.required("severity").asText());
        assertTrue(finding.required("message").asText().contains("MD5"));
        assertEquals("src/Hash.java", finding.at("/occurrences/0/location").asText());
        assertEquals(7, finding.at("/occurrences/0/line").asInt());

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
    void samePolicyEvaluatesAllScannerOutputsAndFollowsTheScannersKeyLinks() throws Exception {
        scan(temp, "code", CHECKOUT.toString(), "code.json");
        evaluate(temp.resolve("code.json"), QUANTUM, 0);

        Path key = FILE_FIXTURES.resolve("pqc_key/mlkem768_public.pem");
        Path layout =
                ImageIT.singleFileImage(temp.resolve("layout"), "key.pem", Files.readAllBytes(key));
        for (String command : List.of("dir", "image")) {
            Path target = command.equals("dir") ? key.getParent() : layout;
            Path report = temp.resolve(command + ".json");
            String version = command.equals("dir") ? "1.6" : "1.7";
            assertEquals(
                    0,
                    invoke(
                            temp,
                            Map.of(),
                            "scan",
                            command,
                            target.toString(),
                            "--spec-version",
                            version,
                            "-o",
                            report.toString()),
                    () -> log(temp));
            var findings = evaluate(report, QUANTUM, 0).required("findings");
            assertEquals(2, findings.size());
            assertTrue(findings.findValuesAsText("name").contains("ML-KEM-768"));
            for (var finding : findings) {
                assertEquals("quantum-safe", finding.required("result").asText());
                assertEquals(1, finding.at("/occurrences/0/line").asInt());
            }
        }
    }

    @Test
    void migrationDeadlinesAndApprovalsDetermineTheExitCode() throws Exception {
        String example = Path.of("examples/migration.cdx.json").toAbsolutePath().toString();
        String policy = Path.of("policies/p256-ca-migration.yaml").toAbsolutePath().toString();
        assertEquals(
                0,
                invoke(
                        temp,
                        Map.of(),
                        "eval",
                        example,
                        "--policy",
                        policy,
                        "--as-of",
                        "2029-12-31"),
                () -> log(temp));
        var warnings = JSON.readTree(log(temp)).required("findings");
        assertEquals(3, warnings.size());
        assertEquals("warning", warnings.at("/0/severity").asText());
        assertEquals(12, warnings.at("/1/occurrences/0/line").asInt());

        assertEquals(
                3,
                invoke(
                        temp,
                        Map.of(),
                        "eval",
                        example,
                        "--policy",
                        policy,
                        "--as-of",
                        "2030-01-01"),
                () -> log(temp));
        var violations = JSON.readTree(log(temp)).required("findings");
        assertEquals(warnings.findValuesAsText("rule"), violations.findValuesAsText("rule"));
        assertEquals("violation", violations.at("/1/severity").asText());
        assertEquals("certs/service.pem", violations.at("/1/occurrences/0/location").asText());
        var exceptions =
                Files.writeString(
                        temp.resolve("exceptions.yaml"),
                        """
                        exceptions:
                          - {rule: ca-key, path: 'certs/**', reason: staged, expires: 2031-01-01}
                          - {rule: chain-ca-key, path: 'certs/**', reason: staged, expires: 2031-01-01}
                          - {rule: expires-after-effective, path: 'certs/**', reason: staged, expires: 2031-01-01}
                        """);
        assertEquals(
                0,
                invoke(
                        temp,
                        Map.of(),
                        "eval",
                        example,
                        "--policy",
                        policy,
                        "--as-of",
                        "2030-01-02",
                        "--exceptions",
                        exceptions.toString()),
                () -> log(temp));
        assertEquals(3, JSON.readTree(log(temp)).required("exceptions").size());
        assertEquals(
                2,
                invoke(
                        temp,
                        Map.of(),
                        "eval",
                        example,
                        "--policy",
                        policy,
                        "--as-of",
                        "not-a-date"));
    }

    @Test
    void directoryAndImageUseTheSameCertificateAndKeyRules() throws Exception {
        var data = Files.readAllBytes(Path.of("src/test/resources/fixtures/ec-certificate.pem"));
        var directory = Files.createDirectory(temp.resolve("files"));
        Files.write(directory.resolve("cert.pem"), data);
        var image = ImageIT.singleFileImage(temp.resolve("layout"), "cert.pem", data);
        var policy =
                Files.writeString(
                        temp.resolve("policy.yaml"),
                        """
                        name: local-migration
                        rule:
                          aggregate:
                            - condition: >-
                                has(certificate.notValidAfter) && timestamp(certificate.notValidAfter)
                                  - timestamp(certificate.notValidBefore) > duration('8760h')
                              output: "{'rule':'validity', 'message':'More than a year.'}"
                            - condition: key.?curve.orValue('') == 'secp256r1'
                              output: "{'rule':'key', 'message':'P-256 key.'}"
                        """);
        for (String command : List.of("dir", "image")) {
            var target = command.equals("dir") ? directory : image;
            scan(temp, command, target.toString(), command + ".json");
            var findings =
                    evaluate(temp.resolve(command + ".json"), policy, 3).required("findings");
            assertEquals(List.of("validity", "key"), findings.findValuesAsText("rule"));
            for (var finding : findings) {
                assertEquals("cert.pem", finding.at("/occurrences/0/location").asText());
                assertEquals(1, finding.at("/occurrences/0/line").asInt());
            }
        }
    }

    @Test
    void errorsAreDistinctFromViolationsAndPublishNoPartialResult() throws Exception {
        assertEquals(0, invoke(temp, Map.of(), "eval", "--help"));
        assertTrue(log(temp).contains("--policy"));
        assertEquals(2, invoke(temp, Map.of(), "eval", EXAMPLE.toString()));

        var bad =
                Files.writeString(
                        temp.resolve("invalid.json"),
                        """
                        {"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"library"}]}
                        """);
        assertEquals(1, invoke(temp, Map.of(), "eval", bad.toString(), "--policy", MD5.toString()));
        assertTrue(
                log(temp).contains("invalid.json") && log(temp).contains("name"), () -> log(temp));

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
        assertEquals(
                1,
                invoke(temp, Map.of(), "eval", EXAMPLE.toString(), "--policy", policy.toString()));
        assertTrue(
                log(temp).contains("missing") && log(temp).contains("public-key@key"),
                () -> log(temp));
        assertFalse(log(temp).contains("\"findings\""));
        assertFalse(log(temp).contains("Exception"));
    }

    private JsonNode evaluate(Path report, Path policy, int exit) throws Exception {
        byte[] before = Files.readAllBytes(report);
        assertEquals(
                exit,
                invoke(temp, Map.of(), "eval", report.toString(), "--policy", policy.toString()),
                () -> log(temp));
        assertArrayEquals(before, Files.readAllBytes(report));
        return JSON.readTree(log(temp));
    }
}
