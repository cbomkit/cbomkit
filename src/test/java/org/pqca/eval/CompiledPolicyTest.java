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
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CompiledPolicyTest {
    private static final Path EXAMPLE = Path.of("examples/assessment.cdx.json");
    private static final Path MD5 = Path.of("policies/no-md5.yaml");

    @Nonnull @TempDir Path temp;

    @Test
    void nestedComponentsAndMultipleOccurrencesDoNotCollapseByName() throws Exception {
        // Use the same name for a container, a nested asset and a top-level asset.
        var result =
                PolicyCompiler.compile(MD5)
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

        // Check findings by reference and keep each component's occurrences together.
        assertFalse(result.passed());
        assertEquals(List.of("a", "b"), result.findings().stream().map(Finding::ref).toList());
        assertEquals(
                List.of(Map.of("location", "one", "line", 2L), Map.of("location", "two")),
                result.findings().getFirst().occurrences());
        assertTrue(result.findings().getLast().occurrences().isEmpty());
    }

    @Test
    void celDistinguishesOmittedFieldsFromExplicitEmptyDependencies() throws Exception {
        // Omit one dependency list and declare the other explicitly empty.
        var saved =
                report(
                        """
                        {"bomFormat":"CycloneDX","specVersion":"1.7",
                         "metadata":{"component":{"type":"application","bom-ref":"app","name":"App",
                           "components":[{"type":"library","bom-ref":"lib","name":"Library"}]}},
                         "dependencies":[{"ref":"app"},{"ref":"lib","dependsOn":[]}]}
                        """);

        // Inspect both the normalized bindings and the original report fields.
        var policy =
                policy(
                        """
                        name: completeness
                        rule:
                          match:
                            - condition: >-
                                !has(bom.version) && size(dependsOn) == 0
                                && bom.dependencies.exists(d, d.ref == component['bom-ref'] && !has(d.dependsOn))
                              output: "{'rule': 'unspecified', 'message': 'Dependency information is missing.'}"
                            - condition: >-
                                component == byRef['app'].components[0]
                                && bom.dependencies.exists(d, d.ref == component['bom-ref'] && d.dependsOn == [])
                              output: "{'rule': 'leaf', 'severity': 'info', 'message': 'No dependencies.'}"
                        """);

        var findings = policy.evaluate(saved).findings();
        assertEquals(List.of("app", "lib"), findings.stream().map(Finding::ref).toList());
        assertEquals(List.of("unspecified", "leaf"), findings.stream().map(Finding::rule).toList());
    }

    @Test
    void aggregateCollectsAllMatchesAndMatchStopsAtTheFirst() throws Exception {
        // Use the same conditions for both policy evaluation modes.
        String source =
                """
                name: review
                rule:
                  variables:
                    - name: isDigest
                      expression: component.name == 'MD5'
                  aggregate:
                    - condition: variables.isDigest
                      output: "{'rule': 'first', 'severity': 'info', 'message': 'Review ' + component.name}"
                    - output: "{'rule': 'second', 'message': 'Fallback'}"
                """;

        // An empty report has no components on which to run the fallback rule.
        var aggregate = policy(source);
        var empty =
                aggregate.evaluate(
                        report(
                                """
                                {"bomFormat":"CycloneDX","specVersion":"1.7"}
                                """));
        assertTrue(empty.passed());
        assertTrue(empty.findings().isEmpty());

        // Aggregation should collect every matching output in order.
        var all = aggregate.evaluate(EXAMPLE);
        assertFalse(all.passed());
        assertNull(all.version());
        assertEquals(
                List.of("first", "second"),
                all.findings().stream()
                        .filter(f -> f.ref().equals("digest"))
                        .map(Finding::rule)
                        .toList());

        // Switching to match should stop at the first successful condition.
        var first = policy(source.replace("aggregate:", "match:")).evaluate(EXAMPLE);
        assertEquals(
                List.of("Review MD5"),
                first.findings().stream()
                        .filter(f -> f.ref().equals("digest"))
                        .map(Finding::message)
                        .toList());
    }

    @Test
    void revisedPolicyCanUseRelationshipsMetadataAndOccurrenceEvidence() throws Exception {
        // Keep the report bytes for comparison after both evaluations.
        Path saved = report(Files.readString(EXAMPLE));
        byte[] before = Files.readAllBytes(saved);

        // Select one component by its dependencies and another by its source line.
        String source =
                """
                name: review@1
                rule:
                  aggregate:
                    - condition: >-
                        bom.specVersion == '1.7' && component['bom-ref'] == 'key'
                        && component.cryptoProperties.relatedCryptoMaterialProperties.size < 3072
                        && dependsOn.exists(ref, byRef[ref].name == 'RSA-2048')
                      output: "{'rule': 'small-key', 'severity': 'violation', 'message': 'Review RSA key size.'}"
                    - condition: component.evidence.occurrences.exists(o, has(o.line) && o.line == 9)
                      output: "{'rule': 'review-source', 'severity': 'info', 'message': 'Review the custom implementation.'}"
                """;

        // Reuse one validated inventory across both revisions and compare with a fresh read.
        var inventory = CbomReader.read(saved);
        assertFalse(policy(source).evaluate(inventory).passed());
        var updated = policy(source.replace("@1", "@2").replace("violation", "warning"));
        var revised = updated.evaluate(inventory);
        assertEquals(updated.evaluate(saved), revised);
        assertTrue(revised.passed());
        assertEquals("2", revised.version());
        assertEquals(
                List.of("key", "unidentified"),
                revised.findings().stream().map(Finding::ref).toList());
        assertArrayEquals(before, Files.readAllBytes(saved));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "{'message':'missing rule'}",
                "{'rule':'a','message':''}",
                "{'rule':'a','message':'bad','severity':'ignored'}",
                "{'rule':'a','message':'bad','bom-ref':'spoofed'}",
                "{'rule':'a','message':component.evidence}"
            })
    void invalidFindingCannotPass(String output) throws IOException {
        var policy = policy("name: broken@2\nrule:\n  match:\n    - output: \"" + output + "\"\n");

        var error = assertThrows(IOException.class, () -> policy.evaluate(EXAMPLE));
        assertTrue(error.getMessage().contains("broken@2"), error::getMessage);
        assertTrue(error.getMessage().contains("digest"), error::getMessage);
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
        var policy = PolicyCompiler.compile(MD5);
        assertThrows(IOException.class, () -> policy.evaluate(report(json)));
    }

    private CompiledPolicy policy(String text) throws IOException {
        return PolicyCompiler.compile(Files.writeString(temp.resolve("policy.yaml"), text));
    }

    private Path report(String json) throws IOException {
        return Files.writeString(temp.resolve("report.json"), json);
    }
}
