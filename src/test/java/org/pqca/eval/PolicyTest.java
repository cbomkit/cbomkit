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

import jakarta.annotation.Nonnull;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.eval.Policy.Finding;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

class PolicyTest {
    private static final Path EXAMPLE = Path.of("examples/assessment.cdx.json");
    private static final Path QUANTUM = Path.of("policies/quantum_safe.yaml");
    private static final Path MD5 = Path.of("policies/no-md5.yaml");

    @Nonnull @TempDir Path temp;

    @Test
    void nestedComponentsAndMultipleOccurrencesDoNotCollapseByName() throws Exception {
        var result =
                Policy.read(MD5)
                        .evaluate(
                                report(
                                        """
                                        {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
                                          {"type":"library","name":"MD5","components":[
                                            {"type":"cryptographic-asset","bom-ref":"a","name":"MD5",
                                             "cryptoProperties":{"assetType":"algorithm"},
                                             "evidence":{"occurrences":[{"location":"one","line":2},{"location":"two"}]}}
                                          ]},
                                          {"type":"cryptographic-asset","bom-ref":"b","name":"MD5",
                                           "cryptoProperties":{"assetType":"algorithm"}}
                                        ]}
                                        """));
        assertFalse(result.passed());
        assertEquals(List.of("a", "b"), result.findings().stream().map(Finding::ref).toList());
        assertEquals(
                List.of(Map.of("location", "one", "line", 2L), Map.of("location", "two")),
                result.findings().getFirst().occurrences());
        assertTrue(result.findings().getLast().occurrences().isEmpty());
    }

    @Test
    void celDistinguishesOmittedFieldsFromExplicitEmptyDependencies() throws Exception {
        var saved =
                report(
                        """
                        {"bomFormat":"CycloneDX","specVersion":"1.7",
                         "metadata":{"component":{"type":"application","bom-ref":"app","name":"App",
                           "components":[{"type":"library","bom-ref":"lib","name":"Library"}]}},
                         "dependencies":[{"ref":"app"},{"ref":"lib","dependsOn":[]}]}
                        """);
        var policy =
                policy(
                        """
                        name: completeness
                        version: "1"
                        rules:
                          - id: unspecified
                            when: >-
                              !has(bom.version) && size(dependsOn) == 0
                              && bom.dependencies.exists(d, d.ref == component['bom-ref'] && !has(d.dependsOn))
                            message: Dependency information is missing.
                          - id: leaf
                            severity: info
                            when: >-
                              component == byRef['app'].components[0]
                              && bom.dependencies.exists(d, d.ref == component['bom-ref'] && d.dependsOn == [])
                            message: Explicitly has no dependencies.
                        """);
        var findings = policy.evaluate(saved).findings();
        assertEquals(List.of("app", "lib"), findings.stream().map(Finding::ref).toList());
        assertEquals(List.of("unspecified", "leaf"), findings.stream().map(Finding::rule).toList());
    }

    @Test
    void emptyInventoryPassesAndAllMatchingRulesFireOnEachComponent() throws Exception {
        var policy =
                policy(
                        """
                        name: review
                        version: "1"
                        rules:
                          - {id: first, when: true, severity: info, message: recorded}
                          - {id: second, when: "component.name == 'MD5'", message: blocked}
                        """);
        var empty =
                policy.evaluate(
                        report(
                                """
                                {"bomFormat":"CycloneDX","specVersion":"1.7"}
                                """));
        assertTrue(empty.passed());
        assertTrue(empty.findings().isEmpty());
        var evaluation = policy.evaluate(EXAMPLE);
        assertFalse(evaluation.passed());
        assertEquals(
                List.of("first", "second"),
                evaluation.findings().stream()
                        .filter(f -> f.ref().equals("digest"))
                        .map(Finding::rule)
                        .toList());
    }

    @Test
    void dynamicNonBooleanCannotSilentlySkipARule() throws Exception {
        var policy =
                policy(
                        """
                        name: broken
                        version: "1"
                        rules:
                          - {id: broken-condition, when: component.name, message: invalid}
                        """);
        var error = assertThrows(IOException.class, () -> policy.evaluate(EXAMPLE));
        assertTrue(error.getMessage().contains("broken-condition.when"));
        assertTrue(error.getMessage().contains("digest"));
    }

    @Test
    void revisedPolicyCanUseRelationshipsMetadataAndOccurrenceEvidence() throws Exception {
        Path saved = report(Files.readString(EXAMPLE));
        byte[] before = Files.readAllBytes(saved);
        var first = Policy.read(QUANTUM).evaluate(saved);
        assertFalse(first.passed());
        assertEquals(
                Map.of(
                        "digest",
                        "na",
                        "key",
                        "quantum-vulnerable",
                        "rsa",
                        "quantum-vulnerable",
                        "kem",
                        "quantum-safe",
                        "tls",
                        "hybrid",
                        "unidentified",
                        "unknown"),
                results(first));
        assertTrue(first.findings().stream().allMatch(f -> f.occurrences().size() == 1));

        var revised =
                policy(
                                """
                                name: quantum_safe
                                version: "3.1"
                                rules:
                                  - id: small-key
                                    severity: warning
                                    when: >-
                                      bom.specVersion == '1.7' && component['bom-ref'] == 'key'
                                      && component.cryptoProperties.relatedCryptoMaterialProperties.size < 3072
                                      && dependsOn.exists(ref, byRef[ref].name == 'RSA-2048')
                                    message: Review RSA key size.
                                  - id: review-source
                                    severity: info
                                    when: component.evidence.occurrences.exists(o, has(o.line) && o.line == 9)
                                    message: Review the custom implementation.
                                """)
                        .evaluate(saved);
        assertTrue(revised.passed());
        assertEquals("3.1", revised.version());
        assertEquals(
                List.of("key", "unidentified"),
                revised.findings().stream().map(Finding::ref).toList());
        assertArrayEquals(before, Files.readAllBytes(saved));
    }

    @Test
    void version16UsesSonarNamesAndNeverAssumesAnUnrecognizedKemIsSafe() throws Exception {
        var evaluation =
                Policy.read(QUANTUM)
                        .evaluate(
                                report(
                                        """
                                        {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
                                          {"type":"cryptographic-asset","bom-ref":"kem","name":"ML-KEM-768",
                                           "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"kem"}}},
                                          {"type":"cryptographic-asset","bom-ref":"dsa","name":"HashML-DSA-65-SHA-512",
                                           "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}}},
                                          {"type":"cryptographic-asset","bom-ref":"slh","name":"SLH-DSA-SHA2-128s",
                                           "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}}},
                                          {"type":"cryptographic-asset","bom-ref":"ec","name":"x25519",
                                           "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"key-agree"}}},
                                          {"type":"cryptographic-asset","bom-ref":"other","name":"ML-KEM-768-extra",
                                           "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"kem"}}}
                                        ]}
                                        """));
        assertEquals(
                Map.of(
                        "kem",
                        "quantum-safe",
                        "dsa",
                        "quantum-safe",
                        "slh",
                        "quantum-safe",
                        "ec",
                        "quantum-vulnerable",
                        "other",
                        "unknown"),
                results(evaluation));
    }

    @Test
    void unresolvedAndIncompleteAssetsAreNotAPassOrAnEvaluationError() throws Exception {
        var evaluation =
                Policy.read(QUANTUM)
                        .evaluate(
                                report(
                                        """
                                        {"bomFormat":"CycloneDX","specVersion":"1.7","components":[
                                          {"type":"library","name":"library"},
                                          {"type":"cryptographic-asset","bom-ref":"missing","name":"Unknown"},
                                          {"type":"cryptographic-asset","bom-ref":"unknown","name":"Unknown",
                                           "cryptoProperties":{"assetType":"algorithm"}},
                                          {"type":"cryptographic-asset","bom-ref":"key","name":"public-key@key",
                                           "cryptoProperties":{"assetType":"related-crypto-material",
                                             "relatedCryptoMaterialProperties":{"type":"public-key","algorithmRef":"absent"}}}
                                        ]}
                                        """));
        assertFalse(evaluation.passed());
        assertEquals(
                Map.of("missing", "unknown", "unknown", "unknown", "key", "unknown"),
                results(evaluation));
    }

    @Test
    void explicitClassificationsTakePrecedenceOverReportedLevels() throws Exception {
        var evaluation =
                Policy.read(QUANTUM)
                        .evaluate(
                                report(
                                        """
                                        {"bomFormat":"CycloneDX","specVersion":"1.7","components":[
                                          {"type":"cryptographic-asset","bom-ref":"rated","name":"Other",
                                           "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"nistQuantumSecurityLevel":3}}},
                                          {"type":"cryptographic-asset","bom-ref":"zero","name":"Unknown",
                                           "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"nistQuantumSecurityLevel":0}}},
                                          {"type":"cryptographic-asset","bom-ref":"rsa","name":"RSA",
                                           "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"nistQuantumSecurityLevel":3}}},
                                          {"type":"cryptographic-asset","bom-ref":"aes","name":"AES-256",
                                           "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{
                                             "primitive":"block-cipher","nistQuantumSecurityLevel":3}}}
                                        ]}
                                        """));
        assertEquals(
                Map.of(
                        "rated",
                        "quantum-safe",
                        "zero",
                        "unknown",
                        "rsa",
                        "quantum-vulnerable",
                        "aes",
                        "na"),
                results(evaluation));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "rules: []",
                "rules: [{id: a, when: '42', message: nope}]",
                "rules: [{id: a, when: 'bad ==', message: nope}]",
                "rules: [{id: a, when: 'absent', message: nope}]",
                "rules: [{id: a, when: true, message: ''}]",
                "rules: [{id: a, when: true, message: nope, severity: ignored}]",
                "rules: [{id: a, when: true, message: nope, typo: extra}]",
                "rules: [{id: a, when: true, when: false, message: nope}]",
                "rules: [{id: a, when: true, message: one}, {id: a, when: false, message: two}]",
                "variables: {component: '42'}\nrules: [{id: a, when: true, message: nope}]",
                "variables: {true: false}\nrules: [{id: a, when: true, message: nope}]"
            })
    void invalidPolicyFailsBeforeVisitingComponents(String source) {
        var error =
                assertThrows(IOException.class, () -> policy("name: test\nversion: 1\n" + source));
        assertTrue(error.getMessage().contains("policy.yaml"), error::getMessage);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "not JSON",
                "{}",
                "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\"}",
                "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\",\"components\":{}}",
                "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\"} {}",
                "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\",\"components\":["
                        + "{\"type\":\"library\",\"name\":\"first\",\"bom-ref\":\"same\"},"
                        + "{\"type\":\"library\",\"name\":\"second\",\"bom-ref\":\"same\"}]}",
                "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.7\",\"components\":["
                    + "{\"type\":\"cryptographic-asset\",\"name\":\"MD5\",\"cryptoProperties\":{\"assetType\":\"algorithm\"}}]}"
            })
    void invalidOrAmbiguousInputCannotPass(String json) throws Exception {
        var policy = Policy.read(MD5);
        assertThrows(IOException.class, () -> policy.evaluate(report(json)));
    }

    private Map<String, String> results(Policy.Evaluation evaluation) {
        return evaluation.findings().stream()
                .collect(Collectors.toMap(Finding::ref, Finding::result));
    }

    private Policy policy(String text) throws IOException {
        return Policy.read(Files.writeString(temp.resolve("policy.yaml"), text));
    }

    private Path report(String json) throws IOException {
        return Files.writeString(temp.resolve("report.json"), json);
    }
}
