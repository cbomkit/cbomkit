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
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.io.TempDir;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class QuantumSafePolicyTest {
    @Nonnull @TempDir Path temp;
    private CompiledPolicy policy;

    @BeforeAll
    void compilePolicy() throws IOException {
        policy = PolicyCompiler.compile(Path.of("policies/quantum_safe.yaml"));
    }

    @Test
    void sampleClassifiesAlgorithmsLinkedKeyAndHybridGroup() throws Exception {
        // Check the policy identity and overall outcome on the bundled example.
        var evaluation = policy.evaluate(Path.of("examples/assessment.cdx.json"));
        assertEquals("quantum_safe", evaluation.policy());
        assertEquals("3.0.0", evaluation.version());
        assertFalse(evaluation.passed());

        // Compare classifications by component reference, including the linked key.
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
                results(evaluation));

        assertTrue(evaluation.findings().stream().allMatch(f -> f.occurrences().size() == 1));
        assertEquals(3, evaluation.findings().stream().filter(Finding::isViolation).count());
    }

    @Test
    void version16UsesSonarNamesAndNeverAssumesAnUnrecognizedKemIsSafe() throws Exception {
        // Include a near match for ML-KEM to catch classifications based only on a prefix.
        var evaluation =
                policy.evaluate(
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
                                  {"type":"cryptographic-asset","bom-ref":"pss","name":"RSA-PSS-SHA-256-MGF1-256-3072",
                                   "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}}},
                                  {"type":"cryptographic-asset","bom-ref":"sm2","name":"SM2",
                                   "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}}},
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
                        "pss",
                        "quantum-vulnerable",
                        "sm2",
                        "quantum-vulnerable",
                        "other",
                        "unknown"),
                results(evaluation));
    }

    @Test
    void unresolvedAndIncompleteAssetsAreNotAPassOrAnEvaluationError() throws Exception {
        // Exercise missing metadata and a key pointing to an absent algorithm together.
        var evaluation =
                policy.evaluate(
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
        // Give RSA and AES the same reported level as an otherwise unknown algorithm.
        var evaluation =
                policy.evaluate(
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

    private Map<String, String> results(EvaluationResult evaluation) {
        return evaluation.findings().stream()
                .collect(
                        Collectors.toMap(
                                Finding::ref,
                                finding ->
                                        Objects.requireNonNull(finding.result(), finding.ref())));
    }

    private Path report(String json) throws IOException {
        return Files.writeString(temp.resolve("report.json"), json);
    }
}
