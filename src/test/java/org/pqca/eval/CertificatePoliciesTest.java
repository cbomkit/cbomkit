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
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

class CertificatePoliciesTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Path EXAMPLE = Path.of("examples/migration.cdx.json");
    private static final Path MIGRATION = Path.of("policies/p256-ca-migration.yaml");
    private static final Path CHECKS = Path.of("policies/certificate-and-key-checks.yaml");
    private static final LocalDate DATE = LocalDate.of(2030, 1, 1);
    private static PolicyEvaluator migration;
    private static PolicyEvaluator checks;
    @TempDir Path temp;
    private ObjectNode bom;

    @BeforeAll
    static void compilePolicies() throws IOException {
        migration = PolicyLoader.load(MIGRATION);
        checks = PolicyLoader.load(CHECKS);
    }

    @BeforeEach
    void readExample() throws IOException {
        bom = (ObjectNode) JSON.readTree(EXAMPLE.toFile());
    }

    @Test
    void checksIssuerKeysSeparatelyFromSubjectKeysAndIncludesTheRoot() throws Exception {
        var warnings = migration.evaluate(EXAMPLE, DATE.minusDays(1), null);
        assertEquals("p256-ca-migration", warnings.policy());
        assertEquals("1", warnings.version());
        assertNotNull(migration.evaluate(EXAMPLE).asOf());
        assertTrue(warnings.passed());
        assertEquals("2029-12-31", warnings.asOf());
        assertEquals(
                List.of("ca-key:ca", "chain-ca-key:leaf", "expires-after-effective:leaf"),
                decisions(warnings));
        assertTrue(warnings.findings().stream().allMatch(f -> f.severity().equals("warning")));
        var violations = migration.evaluate(EXAMPLE, DATE, null);
        assertFalse(violations.passed());
        assertEquals(decisions(warnings), decisions(violations));
        assertTrue(violations.findings().stream().allMatch(Finding::isViolation));

        var rootPolicy = withVariables(MIGRATION, Map.of("caAlgorithm", "'EC-secp384r1'"));
        assertEquals(List.of("ca", "leaf"), refs(rootPolicy.evaluate(saved()), "chain-ca-key"));
        material("ca-key").put("algorithmRef", "p384");
        material("leaf-key").put("algorithmRef", "p256");
        assertTrue(migration.evaluate(saved(), DATE, null).findings().isEmpty());
    }

    @Test
    void publicOnlyDistinguishesStoreTrustFromMembershipAndUsesVerifiedOfflineIssuer()
            throws Exception {
        var publicOnly = withVariables(MIGRATION, Map.of("publicOnly", "true"));
        property("ca", "trustAnchor", "true");
        assertTrue(publicOnly.evaluate(saved()).findings().isEmpty());
        property("ca", "intermediatePrograms", "Mozilla");
        assertEquals(
                List.of("ca-key:ca", "chain-ca-key:leaf", "expires-after-effective:leaf"),
                decisions(publicOnly.evaluate(saved())));
        assertEquals(List.of("client-auth-public:leaf"), decisions(checks.evaluate(saved())));

        var leaf = component("leaf");
        bom.putArray("components").add(leaf);
        bom.remove("dependencies");
        property("leaf", "publicIssuerPrograms", "Mozilla");
        property("leaf", "publicIssuerKeyAlgorithm", "EC-secp256r1");
        var result = publicOnly.evaluate(saved());
        assertEquals(
                List.of("chain-ca-key:leaf", "expires-after-effective:leaf"), decisions(result));
        assertEquals(List.of("client-auth-public:leaf"), decisions(checks.evaluate(saved())));
        assertNull(result.findings().getFirst().result());
        assertTrue(result.findings().getFirst().message().contains("EC-secp256r1"));
    }

    @Test
    void missingAndCyclicIssuerLinksStayUnresolvedEvenWhenNamesMatch() throws Exception {
        var otherCurve = withVariables(MIGRATION, Map.of("caAlgorithm", "'EC-secp521r1'"));
        bom.putArray("dependencies").addObject().put("ref", "leaf").putArray("dependsOn").add("ca");
        var result = otherCurve.evaluate(saved(), DATE, null);
        assertFalse(result.passed());
        assertEquals(List.of("chain-ca-key:ca", "chain-ca-key:leaf"), decisions(result));
        var clientAuth = checks.evaluate(saved());
        assertEquals(List.of("client-auth-public:leaf"), decisions(clientAuth));
        assertEquals("unresolved", clientAuth.findings().getFirst().result());
        assertTrue(result.findings().stream().allMatch(f -> "unresolved".equals(f.result())));
        bom.withArray("dependencies")
                .addObject()
                .put("ref", "ca")
                .putArray("dependsOn")
                .add("leaf");
        assertEquals(decisions(result), decisions(otherCurve.evaluate(saved())));
        bom.withArray("dependencies")
                .addObject()
                .put("ref", "ca")
                .putArray("dependsOn")
                .add("root");
        assertTrue(otherCurve.evaluate(saved()).findings().isEmpty());
    }

    @Test
    void legacyReportCannotSilentlyPassAMatchingCaWhenFlagsAreUnavailable() throws Exception {
        bom.put("specVersion", "1.6");
        for (String ref : List.of("root", "ca", "leaf")) {
            certificate(ref).remove(List.of("certificateExtensions", "fingerprint"));
        }
        material("ca-key").remove("fingerprint");
        var result = migration.evaluate(saved(), DATE, null);
        assertEquals(List.of("ca-key:ca", "chain-ca-key:leaf"), decisions(result));
        assertEquals("unresolved", result.findings().getFirst().result());
        assertEquals("unresolved", result.findings().get(1).result());
        var custom =
                load(
                        """
                        name: review-curve
                        rule:
                          match:
                            - condition: key.?curve.orValue('') == 'secp256r1' && !has(key.size)
                              output: "{'rule': 'review-ec', 'message': key.algorithm}"
                        """);
        assertEquals(List.of("review-ec:ca-key"), decisions(custom.evaluate(saved())));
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
        var result = migration.evaluate(saved());
        assertEquals(List.of("leaf"), refs(result, "chain-ca-key"));
        assertNull(result.findings().getFirst().result());
        material.remove("relatedCryptographicAssets");
        var unresolved = migration.evaluate(saved());
        assertEquals(List.of("leaf"), refs(unresolved, "chain-ca-key"));
        assertTrue(unresolved.findings().stream().allMatch(f -> "unresolved".equals(f.result())));
        var keyChecks = checks.evaluate(saved());
        assertEquals(List.of("signing-key:ca-key", "key:ca-key"), decisions(keyChecks));
        assertTrue(keyChecks.findings().stream().allMatch(f -> "unresolved".equals(f.result())));
    }

    @Test
    void anUnspecifiedEcCurveLeavesBothCaChecksUnresolved() throws Exception {
        var algorithm = component("p256").put("name", "EC");
        ((ObjectNode) algorithm.at("/cryptoProperties/algorithmProperties")).remove("curve");
        var result = migration.evaluate(saved(), DATE, null);
        assertEquals(List.of("ca-key:ca", "chain-ca-key:leaf"), decisions(result));
        assertTrue(result.findings().stream().allMatch(f -> "unresolved".equals(f.result())));
        algorithm.put("name", "RSA-4096");
        assertTrue(migration.evaluate(saved()).findings().isEmpty());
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
        var revised =
                withVariables(CHECKS, Map.of("issuedAfter", "'2029-05-31'", "maxDays", "365"));
        assertTrue(refs(revised.evaluate(saved()), "validity").isEmpty());
        certificate("leaf").put("notValidAfter", "2030-06-01T01:00:01+01:00");
        assertEquals(List.of("leaf"), refs(revised.evaluate(saved()), "validity"));
        certificate("leaf").put("notValidBefore", "2029-06-01T00:01:00+01:00");
        var earlier = revised.evaluate(saved());
        assertTrue(refs(earlier, "validity").isEmpty());
        certificate("leaf").remove("notValidAfter");
        assertTrue(refs(revised.evaluate(saved()), "validity").isEmpty());
        var recentCas = withVariables(MIGRATION, Map.of("caIssuedAfter", "'2026-01-01'"));
        assertTrue(refs(recentCas.evaluate(saved()), "ca-key").isEmpty());
        certificate("ca").put("notValidBefore", "2026-01-02T00:00:00Z");
        assertEquals(List.of("ca"), refs(recentCas.evaluate(saved()), "ca-key"));
    }

    @Test
    void expiryNeedsAMatchingSourceAndStrictlyLaterExpiry() throws Exception {
        for (String end : List.of("2029-12-31T23:59:59Z", "2030-01-01T00:00:00Z")) {
            certificate("leaf").put("notValidAfter", end);
            assertEquals(
                    List.of("ca-key:ca", "chain-ca-key:leaf"),
                    decisions(migration.evaluate(saved())));
        }
        certificate("leaf").put("notValidAfter", "2030-01-01T00:00:01Z");
        assertEquals(List.of("leaf"), refs(migration.evaluate(saved()), "expires-after-effective"));
        var deferred = withVariables(MIGRATION, Map.of("effective", "'2031-01-01'"));
        var revised = deferred.evaluate(saved(), DATE, null);
        assertTrue(revised.passed());
        assertEquals(List.of("ca-key:ca", "chain-ca-key:leaf"), decisions(revised));
        certificate("leaf").remove("notValidAfter");
        assertEquals("unresolved", migration.evaluate(saved()).findings().getLast().result());
        assertEquals("unresolved", checks.evaluate(saved()).findings().getFirst().result());
    }

    @Test
    void signingUsesIssuerLinksExactUsagesOrConfiguredPaths() throws Exception {
        component("p384").put("name", "Ed25519");
        component("p256").put("name", "Ed25519");
        assertEquals(List.of("root-key", "ca-key"), refs(checks.evaluate(saved()), "signing-key"));
        var usage = (ObjectNode) certificate("leaf").at("/certificateExtensions/1");
        for (String role : List.of("codeSigning", "tokenSigning")) {
            usage.put("commonExtensionValue", "serverAuth, " + role);
            assertTrue(refs(checks.evaluate(saved()), "signing-key").contains("leaf-key"));
        }
        usage.put("commonExtensionValue", "notcodeSigning");
        assertFalse(refs(checks.evaluate(saved()), "signing-key").contains("leaf-key"));
        var occurrence = (ObjectNode) component("leaf-key").at("/evidence/occurrences/0");
        occurrence.put("location", "tokens/service.pem");
        assertTrue(refs(checks.evaluate(saved()), "signing-key").contains("leaf-key"));
        occurrence
                .put("location", "service.pem")
                .put("additionalContext", "OpenSSH signing CA key");
        assertTrue(refs(checks.evaluate(saved()), "signing-key").contains("leaf-key"));
    }

    @Test
    void minimumSizeAndAlgorithmAreConjunctive() throws Exception {
        Path report = Path.of("examples/assessment.cdx.json");
        var result = checks.evaluate(report);
        assertEquals("certificate-and-key-checks", result.policy());
        assertEquals("1", result.version());
        assertEquals(List.of("key:key"), decisions(result));
        assertNull(result.asOf());
        assertTrue(withVariables(CHECKS, Map.of("minRsaBits", "2048")).evaluate(report).passed());
        assertTrue(checks.evaluate(EXAMPLE).findings().isEmpty());
        assertTrue(migration.evaluate(report).findings().isEmpty());
    }

    @Test
    void rsaNameDoesNotSupplyAMissingSize() throws Exception {
        bom = (ObjectNode) JSON.readTree(Path.of("examples/assessment.cdx.json").toFile());
        material("key").remove("size");
        var result = checks.evaluate(saved());
        assertEquals(List.of("key:key"), decisions(result));
        assertEquals("unresolved", result.findings().getFirst().result());
    }

    @Test
    void migrationUsesOnlyTheStandardCelPolicyFormat() {
        assertThrows(
                IOException.class,
                () ->
                        load(
                                """
                                name: unsupported
                                rules:
                                  - {rule: ca-key, curve: P-256}
                                """));
    }

    private PolicyEvaluator load(String policy) throws IOException {
        return PolicyLoader.load(Files.writeString(temp.resolve("policy.yaml"), policy));
    }

    private PolicyEvaluator withVariables(Path file, Map<String, String> replacements)
            throws IOException {
        var yaml = new YAMLMapper();
        var document = yaml.readTree(file.toFile());
        for (var variable : document.at("/rule/variables")) {
            var value = replacements.get(variable.get("name").asText());
            if (value != null) {
                ((ObjectNode) variable).put("expression", value);
            }
        }
        return load(yaml.writeValueAsString(document));
    }

    private List<String> refs(Evaluation result, String rule) {
        return result.findings().stream()
                .filter(f -> f.rule().equals(rule))
                .map(Finding::ref)
                .toList();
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
