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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;

class MigrationRulesTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Path EXAMPLE = Path.of("examples/migration.cdx.json");
    private static final Path POLICY = Path.of("policies/migration.yaml");
    private static final LocalDate DATE = LocalDate.of(2030, 1, 1);
    @TempDir Path temp;
    private ObjectNode bom;

    @BeforeEach
    void readExample() throws IOException {
        bom = (ObjectNode) JSON.readTree(EXAMPLE.toFile());
    }

    @Test
    void checksIssuerKeysSeparatelyFromSubjectKeysAndIncludesTheRoot() throws Exception {
        var policy = PolicyLoader.load(POLICY);
        var warnings = policy.evaluate(EXAMPLE, DATE.minusDays(1), null);
        assertTrue(warnings.passed());
        assertEquals("2029-12-31", warnings.asOf());
        assertEquals(
                List.of("ca-key:ca", "chain-ca-key:leaf", "expires-after-effective:leaf"),
                decisions(warnings));
        assertTrue(warnings.findings().stream().allMatch(f -> f.severity().equals("warning")));
        var violations = policy.evaluate(EXAMPLE, DATE, null);
        assertFalse(violations.passed());
        assertEquals(decisions(warnings), decisions(violations));
        assertTrue(violations.findings().stream().allMatch(Finding::isViolation));

        assertEquals(
                List.of("chain-ca-key:ca", "chain-ca-key:leaf"),
                decisions(evaluate("- {rule: chain-ca-key, curve: P-384}")));
        material("ca-key").put("algorithmRef", "p384");
        material("leaf-key").put("algorithmRef", "p256");
        assertTrue(policy.evaluate(saved(), DATE, null).findings().isEmpty());
    }

    @Test
    void publicOnlyDistinguishesStoreTrustFromMembershipAndUsesVerifiedOfflineIssuer()
            throws Exception {
        String rules =
                """
                - {rule: ca-key, curve: P-256, publicOnly: true}
                - {rule: chain-ca-key, curve: P-256, publicOnly: true}
                - {rule: client-auth-public}
                """;
        property("ca", "trustAnchor", "true");
        assertTrue(evaluate(rules).findings().isEmpty());
        property("ca", "intermediatePrograms", "Mozilla");
        assertEquals(
                List.of("ca-key:ca", "chain-ca-key:leaf", "client-auth-public:leaf"),
                decisions(evaluate(rules)));

        var leaf = component("leaf");
        bom.putArray("components").add(leaf);
        bom.remove("dependencies");
        property("leaf", "publicIssuerPrograms", "Mozilla");
        property("leaf", "publicIssuerKeyAlgorithm", "EC-secp256r1");
        var result = evaluate(rules);
        assertEquals(List.of("chain-ca-key:leaf", "client-auth-public:leaf"), decisions(result));
        assertNull(result.findings().getFirst().result());
        assertTrue(result.findings().getFirst().message().contains("EC-secp256r1"));
    }

    @Test
    void missingAndCyclicIssuerLinksStayUnresolvedEvenWhenNamesMatch() throws Exception {
        String rules = "- {rule: chain-ca-key, curve: P-521}";
        bom.putArray("dependencies").addObject().put("ref", "leaf").putArray("dependsOn").add("ca");
        var result = evaluate(rules);
        assertFalse(result.passed());
        assertEquals(List.of("chain-ca-key:ca", "chain-ca-key:leaf"), decisions(result));
        assertTrue(result.findings().stream().allMatch(f -> "unresolved".equals(f.result())));
        bom.withArray("dependencies")
                .addObject()
                .put("ref", "ca")
                .putArray("dependsOn")
                .add("leaf");
        assertEquals(decisions(result), decisions(evaluate(rules)));
        bom.withArray("dependencies")
                .addObject()
                .put("ref", "ca")
                .putArray("dependsOn")
                .add("root");
        assertTrue(evaluate(rules).passed());
    }

    @Test
    void legacyReportCannotSilentlyPassAMatchingCaWhenFlagsAreUnavailable() throws Exception {
        bom.put("specVersion", "1.6");
        for (String ref : List.of("root", "ca", "leaf")) {
            certificate(ref).remove(List.of("certificateExtensions", "fingerprint"));
        }
        material("ca-key").remove("fingerprint");
        var result =
                evaluate(
                        """
                        - {rule: ca-key, curve: P-256}
                        - {rule: chain-ca-key, curve: P-256}
                        - {rule: key, algorithm: EC, minBits: 384}
                        """);
        assertEquals(List.of("ca-key:ca", "chain-ca-key:leaf", "key:ca-key"), decisions(result));
        assertEquals("unresolved", result.findings().getFirst().result());
        assertEquals("unresolved", result.findings().get(1).result());
        assertNull(result.findings().getLast().result());
    }

    @Test
    void followsRelatedAssetsWithoutLegacyRefsAndReportsMissingIssuerKeys() throws Exception {
        bom.remove("dependencies");
        certificate("leaf")
                .putArray("relatedCryptographicAssets")
                .addObject()
                .put("type", "issuer")
                .put("ref", "ca");
        certificate("ca").remove("subjectPublicKeyRef");
        var links = certificate("ca").putArray("relatedCryptographicAssets");
        links.addObject().put("type", "issuer").put("ref", "root");
        links.addObject().put("type", "publicKey").put("ref", "ca-key");
        var material = material("ca-key");
        material.remove("algorithmRef");
        material.putArray("relatedCryptographicAssets")
                .addObject()
                .put("type", "algorithm")
                .put("ref", "p256");
        String rules = "- {rule: chain-ca-key, curve: P-256}";
        var result = evaluate(rules);
        assertEquals(List.of("chain-ca-key:leaf"), decisions(result));
        assertNull(result.findings().getFirst().result());
        material.remove("relatedCryptographicAssets");
        assertEquals("unresolved", evaluate(rules).findings().getFirst().result());
    }

    @Test
    void celReceivesAnOrderedChainAndTheEvaluationDate() throws Exception {
        var policy =
                load(
                        """
                        name: chain
                        rule:
                          match:
                            - condition: >-
                                asOf == '2030-01-01' && chainResolved && size(chain) == 2 &&
                                chain[0].ca && chain[0].curve == 'secp256r1' && !chain[0]['public']
                                && chain[1].algorithm == 'EC-secp384r1'
                              output: "{'rule':'chain', 'message':chain[0].name}"
                        """);
        var result = policy.evaluate(EXAMPLE, DATE, null);
        assertEquals(List.of("chain:leaf"), decisions(result));
        assertEquals("Intermediate", result.findings().getFirst().message());
    }

    @Test
    void issuanceAndValidityUseUtcAndExactDurations() throws Exception {
        String rules =
                """
                - {rule: validity, issuedAfter: 2029-05-31, maxDays: 365}
                - {rule: ca-key, issuedAfter: 2026-01-01, curve: P-256}
                """;
        assertTrue(evaluate(rules).passed());
        certificate("leaf").put("notValidAfter", "2030-06-01T01:00:01+01:00");
        assertEquals(List.of("validity:leaf"), decisions(evaluate(rules)));
        certificate("leaf").put("notValidBefore", "2029-06-01T00:01:00+01:00");
        assertTrue(evaluate(rules).passed());
        certificate("ca").put("notValidBefore", "2026-01-02T00:00:00Z");
        assertEquals(List.of("ca-key:ca"), decisions(evaluate(rules)));
    }

    @Test
    void expiryNeedsAMatchingSourceAndStrictlyLaterExpiry() throws Exception {
        String rules =
                """
                - {rule: expires-after-effective, source: deadline}
                - {rule: chain-ca-key, id: deadline, curve: P-256, effective: 2030-01-01}
                """;
        for (String end : List.of("2029-12-31T23:59:59Z", "2030-01-01T00:00:00Z")) {
            certificate("leaf").put("notValidAfter", end);
            assertEquals(List.of("deadline:leaf"), decisions(evaluate(rules)));
        }
        certificate("leaf").put("notValidAfter", "2030-01-01T00:00:01Z");
        assertEquals(
                List.of("deadline:leaf", "expires-after-effective:leaf"),
                decisions(evaluate(rules)));
        assertTrue(evaluate(rules.replace("P-256", "P-521")).passed());
    }

    @Test
    void signingUsesIssuerLinksExactUsagesOrConfiguredPaths() throws Exception {
        String signing = "- {rule: signing-key, algorithm: EC}";
        assertEquals(
                List.of("signing-key:root-key", "signing-key:ca-key"),
                decisions(evaluate(signing)));
        var usage = (ObjectNode) certificate("leaf").at("/certificateExtensions/1");
        for (String role : List.of("codeSigning", "tokenSigning")) {
            usage.put("commonExtensionValue", "serverAuth, " + role);
            assertTrue(decisions(evaluate(signing)).contains("signing-key:leaf-key"));
        }
        usage.put("commonExtensionValue", "notcodeSigning");
        assertFalse(decisions(evaluate(signing)).contains("signing-key:leaf-key"));
        assertTrue(
                decisions(evaluate("- {rule: signing-key, curve: P-384, path: '**/service.pem'}"))
                        .contains("signing-key:leaf-key"));
    }

    @Test
    void minimumSizeAndAlgorithmAreConjunctive() throws Exception {
        var policy =
                load(
                        """
                        name: keys
                        rules:
                          - {rule: key, id: small, algorithm: RSA, minBits: 3072}
                          - {rule: key, id: equal, algorithm: RSA, minBits: 2048}
                          - {rule: key, id: other, algorithm: Ed25519}
                        """);
        var result = policy.evaluate(Path.of("examples/assessment.cdx.json"));
        assertEquals(List.of("small:key"), decisions(result));
        component("p256").put("name", "Ed25519");
        assertEquals(List.of("other:ca-key"), decisions(policy.evaluate(saved())));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "{rule: ca-key}",
                "{rule: key, minBits: -1}",
                "{rule: ca-key, curve: EC, publicOnly: 'false'}",
                "{rule: key, algorithm: RSA, effective: 2030-02-29}",
                "{rule: validity, maxDays: 1.5}",
                "{rule: expires-after-effective, source: typo}",
                "{rule: not-a-rule}",
                "{rule: client-auth-public, publicOnly: false}",
                "{rule: signing-key, curve: EC, path: '['}",
                "{rule: key, algorithm: RSA, minBitz: 2048}",
                "{rule: key, algorithm: RSA}, {rule: key, curve: EC}"
            })
    void rejectsConfigurationErrorsBeforeEvaluation(String entry) {
        assertThrows(IOException.class, () -> load("name: invalid\nrules: [" + entry + "]"));
    }

    private PolicyEvaluator load(String policy) throws IOException {
        return PolicyLoader.load(Files.writeString(temp.resolve("policy.yaml"), policy));
    }

    private Evaluation evaluate(String rules) throws IOException {
        return load("name: rules\nrules:\n" + rules).evaluate(saved(), DATE, null);
    }

    private List<String> decisions(Evaluation result) {
        return result.findings().stream().map(f -> f.rule() + ":" + f.ref()).toList();
    }

    private ObjectNode component(String ref) {
        for (var node : bom.get("components")) {
            if (node.get("bom-ref").asText().equals(ref)) {
                return (ObjectNode) node;
            }
        }
        throw new AssertionError(ref);
    }

    private ObjectNode certificate(String ref) {
        return (ObjectNode) component(ref).at("/cryptoProperties/certificateProperties");
    }

    private ObjectNode material(String ref) {
        return (ObjectNode) component(ref).at("/cryptoProperties/relatedCryptoMaterialProperties");
    }

    private void property(String ref, String key, String value) {
        component(ref)
                .withArray("properties")
                .addObject()
                .put("name", "cbomkit:" + key)
                .put("value", value);
    }

    private Path saved() throws IOException {
        return Files.writeString(temp.resolve("report.json"), bom.toString());
    }
}
