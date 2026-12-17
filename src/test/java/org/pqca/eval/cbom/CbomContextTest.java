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
package org.pqca.eval.cbom;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

class CbomContextTest {
    private static final Path EXAMPLE = Path.of("examples/migration.cdx.json");
    private static final LocalDate DATE = LocalDate.of(2030, 1, 1);
    @TempDir Path temp;

    @Test
    void certificateAndSubjectKeyShareOnlyThePublicKeyFingerprint() throws IOException {
        var context = CbomContext.read(EXAMPLE);
        var ca = component(context, "ca");
        var key = component(context, "ca-key");
        assertNull(ca.key());
        assertNull(key.certificate());
        assertEquals(key.key(), ca.certificate().subjectKey());
        assertEquals(List.of("ca-key", "root"), ca.dependsOn());
        assertEquals(List.of("root"), ca.certificate().issuerRefs());
        assertTrue(ca.matchesCertificate("%064d".formatted(1)));
        assertFalse(key.matchesCertificate("%064d".formatted(1)));
        assertTrue(ca.matchesPublicKey("%064d".formatted(2)));
        assertTrue(key.matchesPublicKey("%064d".formatted(2)));
        assertFalse(component(context, "leaf").matchesPublicKey("%064d".formatted(2)));
        assertEquals(Map.of(), context.bindings(ca, DATE).get("key"));
        assertEquals(Map.of(), context.bindings(key, DATE).get("certificate"));
    }

    @Test
    void crossSignedIssuersKeepDocumentOrderAndVisitTheSharedRootOnce() throws IOException {
        var report = (ObjectNode) new ObjectMapper().readTree(EXAMPLE.toFile());
        var components = report.withArray("components");
        var other = ((ObjectNode) components.get(1)).deepCopy();
        other.put("bom-ref", "other-ca").put("name", "Other CA");
        components.add(other);
        other.withObject("/cryptoProperties/certificateProperties")
                .putArray("relatedCryptographicAssets")
                .addObject()
                .put("type", "issuer")
                .put("ref", "root");
        var leaf = (ObjectNode) components.get(2);
        var links =
                leaf.withObject("/cryptoProperties/certificateProperties")
                        .putArray("relatedCryptographicAssets");
        links.addObject().put("type", "issuer").put("ref", "ca");
        links.addObject().put("type", "issuer").put("ref", "other-ca");

        var context =
                CbomContext.read(Files.writeString(temp.resolve("cross.json"), report.toString()));
        var subject = component(context, "leaf");
        var ca = component(context, "ca").certificate();
        var otherCa = component(context, "other-ca").certificate();
        var root = component(context, "root").certificate();
        var bindings = context.bindings(subject, DATE);
        assertEquals(List.of("ca", "other-ca"), subject.certificate().issuerRefs());
        assertEquals(List.of(ca.fields(), otherCa.fields(), root.fields()), bindings.get("chain"));
        assertEquals(true, bindings.get("chainResolved"));
        var key = (Map<?, ?>) context.bindings(component(context, "ca-key"), DATE).get("key");
        assertEquals(List.of(ca.fields(), otherCa.fields()), key.get("certificates"));
        assertEquals(true, key.get("issuesCertificates"));
    }

    @Test
    void preservesRegistryFieldsAndLeavesMissingKeyDetailsAbsent() throws IOException {
        var report = new ObjectMapper().readTree(EXAMPLE.toFile());
        var algorithm =
                (ObjectNode) report.at("/components/6/cryptoProperties/algorithmProperties");
        algorithm.remove("curve");
        algorithm.put("ellipticCurve", "nist/P-256");
        var context =
                CbomContext.read(
                        Files.writeString(temp.resolve("registry.json"), report.toString()));
        var key = (Map<?, ?>) context.bindings(component(context, "ca-key"), DATE).get("key");
        var cert = component(context, "ca").certificate().fields();
        for (var fields : List.of(key, cert)) {
            assertEquals("EC-secp256r1", fields.get("algorithm"));
            assertEquals("nist/P-256", fields.get("ellipticCurve"));
            assertFalse(fields.containsKey("curve"));
            assertFalse(fields.containsKey("algorithmFamily"));
            assertFalse(fields.containsKey("size"));
        }
    }

    private static Component component(CbomContext context, String ref) {
        return context.components().stream()
                .filter(c -> ref.equals(c.ref()))
                .findFirst()
                .orElseThrow();
    }
}
