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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

class CertificateChainsTest {
    @Test
    void cyclesAndMissingTargetsDoNotHideCompleteBranches() {
        // Both sides reach the same root. One also loops back to the subject.
        var leaf = certificate("leaf", "a", "a", "b", "unresolved");
        var a = certificate("a", "leaf", "root");
        var b = certificate("b", "root");
        var root = certificate("root");
        root.put("properties", List.of(property("selfSigned", "true")));
        var inventory = inventory(List.of(leaf, a, b, root));

        // Repeated links collapse, but shared ancestors are visited once per path.
        var paths = inventory.chainsOf(inventory.components().getFirst());
        assertEquals(
                List.of("cycle", "root", "root", "missing"),
                paths.stream().map(c -> c.get("end")).toList());
        assertEquals(List.of("a"), names(paths.get(0)));
        assertEquals(List.of("a", "root"), names(paths.get(1)));
        assertEquals(List.of("b", "root"), names(paths.get(2)));
        assertEquals(List.of(), names(paths.get(3)));
        assertEquals(
                List.of(Map.of("issuers", List.of(), "end", "root")),
                inventory.chainsOf(inventory.components().getLast()));
    }

    @Test
    void equalNamesAndTrustCannotEstablishARootInAnOlderReport() {
        // A 1.7 dependency without an issuer label is insufficient, even for two certificates.
        var leaf = certificate("same");
        leaf.put("properties", List.of(property("trustAnchor", "true")));
        var other = certificate("other");
        var inventory =
                new CbomInventory(
                        Map.of(
                                "specVersion",
                                "1.7",
                                "components",
                                List.of(leaf, other),
                                "dependencies",
                                List.of(Map.of("ref", "same", "dependsOn", List.of("other")))));
        assertEquals(
                List.of(Map.of("issuers", List.of(), "end", "missing")),
                inventory.chainsOf(inventory.components().getFirst()));
    }

    @Test
    void trustVariantsOfOneCertificateCannotRepeatWithinAPath() {
        // Component IDs differ but both carry the same whole-certificate fingerprint.
        var first = certificate("a", "b");
        var second = certificate("b");
        String sha256 = "ab".repeat(32);
        first.put("name", "certificate@id:" + "cd".repeat(32));
        first.put("properties", List.of(property("certificateSha256", sha256)));
        second.put("name", "certificate@id:" + sha256);
        var inventory = inventory(List.of(certificate("leaf", "a"), first, second));

        // Stop before repeating the certificate, including when evaluating the first copy.
        var path = inventory.chainsOf(inventory.components().getFirst()).getFirst();
        assertEquals("cycle", path.get("end"));
        assertEquals(List.of("a"), names(path));
        assertEquals(sha256, issuers(path).getFirst().get("sha256"));
        assertEquals(
                List.of(Map.of("issuers", List.of(), "end", "cycle")),
                inventory.chainsOf(inventory.components().get(1)));
    }

    @Test
    void publicIssuerWithTheSubjectsFingerprintEndsInACycle() {
        // A CCADB entry has no component reference, so only its fingerprint reveals the cycle.
        String sha256 = "12".repeat(32);
        var subject = certificate("subject");
        subject.put("name", "certificate@id:" + sha256);
        subject.put(
                "properties",
                List.of(
                        property("publicIssuerSha256", sha256),
                        property("publicIssuerPrograms", "Chrome")));
        var inventory = inventory(List.of(subject));
        assertEquals(
                List.of(Map.of("issuers", List.of(), "end", "cycle")),
                inventory.chainsOf(inventory.components().getFirst()));
    }

    @Test
    void typedLinksSupplyTheSubjectKeyAndMembershipEndsAnUnresolvedPublicChain() {
        // Only typed links identify the subject key. A signature algorithm is also present.
        var ca =
                asset(
                        "ca",
                        "certificate",
                        "certificateProperties",
                        Map.of(
                                "relatedCryptographicAssets",
                                        List.of(
                                                link("algorithm", "signature"),
                                                link("publicKey", "key")),
                                "certificateExtensions",
                                        List.of(
                                                Map.of(
                                                        "commonExtensionName",
                                                        "basicConstraints",
                                                        "commonExtensionValue",
                                                        "CA:FALSE")),
                                "fingerprint",
                                        Map.of("alg", "SHA-256", "content", "ef".repeat(32))));
        ca.put("properties", List.of(property("intermediatePrograms", "Apple")));
        var key =
                asset(
                        "key",
                        "related-crypto-material",
                        "relatedCryptoMaterialProperties",
                        Map.of(
                                "type",
                                "public-key",
                                "size",
                                3072L,
                                "relatedCryptographicAssets",
                                List.of(link("algorithm", "RSA-3072"))));
        var inventory =
                inventory(
                        List.of(
                                certificate("leaf", "ca"),
                                ca,
                                key,
                                asset("RSA-3072", "algorithm", "algorithmProperties", Map.of()),
                                asset(
                                        "signature",
                                        "algorithm",
                                        "algorithmProperties",
                                        Map.of("curve", "secp256r1"))));

        // Never substitute the signature curve or the fingerprint over TBSCertificate.
        var path = inventory.chainsOf(inventory.components().getFirst()).getFirst();
        assertEquals("public", path.get("end"));
        var issuer = issuers(path).getFirst();
        assertEquals("RSA-3072", issuer.get("algorithm"));
        assertEquals(3072L, issuer.get("size"));
        assertFalse(issuer.containsKey("curve"));
        assertFalse(issuer.containsKey("sha256"));
        assertEquals(false, issuer.get("ca"));
        assertEquals(true, issuer.get("caKnown"));
        assertEquals(List.of("Apple"), issuer.get("intermediatePrograms"));
    }

    @Test
    void olderPublicIssuerPropertiesKeepOneEntryWithoutGuessingRolesOrFingerprint() {
        // Old reports merged several issuer matches on the child without assigning program roles.
        var leaf = certificate("leaf");
        leaf.put(
                "properties",
                List.of(
                        property("publicIssuerSha256", "aa".repeat(32)),
                        property("publicIssuerSha256", "bb".repeat(32)),
                        property("publicIssuerPrograms", "Apple"),
                        property("publicIssuerPrograms", "Chrome"),
                        property("publicIssuerKeyAlgorithm", "EC-secp256r1")));
        var inventory = inventory(List.of(leaf));

        // Include the merged names without attributing them to a particular root or intermediate.
        var paths = inventory.chainsOf(inventory.components().getFirst());
        assertEquals(1, paths.size());
        assertEquals("public", paths.getFirst().get("end"));
        var issuers = issuers(paths.getFirst());
        assertEquals(1, issuers.size());
        var issuer = issuers.getFirst();
        assertEquals("ccadb", issuer.get("source"));
        assertEquals("EC-secp256r1", issuer.get("algorithm"));
        assertEquals(List.of("Apple", "Chrome"), issuer.get("programs"));
        assertEquals(List.of(), issuer.get("rootPrograms"));
        assertEquals(List.of(), issuer.get("intermediatePrograms"));
        assertFalse(issuer.containsKey("sha256"));
    }

    @Test
    void exactDepthIsCompleteAndLongerPathsKeepTheirFirstIssuers() {
        // Start one hop beyond the limit so the next component sits exactly on the boundary.
        int depth = CertificateChains.MAX_DEPTH;
        var nodes = new ArrayList<Map<String, Object>>();
        for (int i = 0; i <= depth; i++) {
            nodes.add(certificate("c" + i, "c" + (i + 1)));
        }
        var root = certificate("c" + (depth + 1));
        root.put("properties", List.of(property("selfSigned", "true")));
        nodes.add(root);
        var inventory = inventory(nodes);

        // Only an omitted issuer justifies truncation.
        var over = inventory.chainsOf(inventory.components().getFirst()).getFirst();
        assertEquals("truncated", over.get("end"));
        assertEquals(depth, issuers(over).size());
        assertEquals("c" + depth, names(over).getLast());
        var exact = inventory.chainsOf(inventory.components().get(1)).getFirst();
        assertEquals("root", exact.get("end"));
        assertEquals(depth, issuers(exact).size());
    }

    @Test
    void pathLimitIsPerSubjectAndOnlySignalsWhenAnotherPathExists() {
        // A shared parent has exactly the maximum number of paths; add a sibling above it.
        int limit = CertificateChains.MAX_CHAINS;
        String[] refs =
                IntStream.range(0, limit).mapToObj(i -> "issuer" + i).toArray(String[]::new);
        var nodes = new ArrayList<Map<String, Object>>();
        nodes.add(certificate("over", "exact", "extra"));
        nodes.add(certificate("exact", refs));
        nodes.add(certificate("extra"));
        for (String ref : refs) {
            nodes.add(certificate(ref));
        }
        var inventory = inventory(nodes);

        // All complete prefixes survive and only the subject with omitted paths gets a marker.
        var over = inventory.chainsOf(inventory.components().getFirst());
        assertEquals(limit + 1, over.size());
        assertEquals(List.of("exact", refs[limit - 1]), names(over.get(limit - 1)));
        assertEquals(Map.of("issuers", List.of(), "end", "truncated"), over.getLast());
        var exact = inventory.chainsOf(inventory.components().get(1));
        assertEquals(limit, exact.size());
        assertTrue(exact.stream().allMatch(c -> "missing".equals(c.get("end"))));
    }

    private static CbomInventory inventory(List<Map<String, Object>> components) {
        return new CbomInventory(Map.of("specVersion", "1.7", "components", components));
    }

    private static Map<String, Object> certificate(String name, String... refs) {
        return asset(
                name,
                "certificate",
                "certificateProperties",
                Map.of(
                        "subjectName",
                        name,
                        "issuerName",
                        name,
                        "relatedCryptographicAssets",
                        Arrays.stream(refs).map(ref -> link("issuer", ref)).toList()));
    }

    private static Map<String, Object> asset(
            String name, String type, String key, Map<String, Object> fields) {
        return new HashMap<>(
                Map.of(
                        "name",
                        name,
                        "bom-ref",
                        name,
                        "cryptoProperties",
                        Map.of("assetType", type, key, fields)));
    }

    private static Map<String, String> property(String name, String value) {
        return Map.of("name", "cbomkit:" + name, "value", value);
    }

    private static Map<String, String> link(String type, String ref) {
        return Map.of("type", type, "ref", ref);
    }

    private static List<Object> names(Map<String, Object> path) {
        return issuers(path).stream().map(i -> i.get("name")).toList();
    }

    private static List<Map<String, Object>> issuers(Map<String, Object> path) {
        return CbomInventory.objects(path, "issuers");
    }
}
