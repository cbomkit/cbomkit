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

import static org.pqca.eval.cbom.CbomJson.*;

import jakarta.annotation.Nonnull;

import java.io.IOException;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** One report, its original component and dependency indexes, and the facts exposed to CEL. */
public final class CbomContext {
    private final Map<String, Object> bom;
    private final List<Component> components;
    private final Map<String, Map<String, Object>> byRef = new HashMap<>();
    private final Map<String, Certificate> certificates = new HashMap<>();
    private final Map<String, List<Certificate>> certificatesByKey = new HashMap<>();
    private final Set<String> issuerRefs = new HashSet<>();

    @Nonnull
    public static CbomContext read(@Nonnull Path file) throws IOException {
        try {
            return new CbomContext(CbomJson.read(file));
        } catch (IOException | IllegalArgumentException error) {
            throw new IOException("Invalid CBOM " + file + ": " + error.getMessage(), error);
        }
    }

    private CbomContext(Map<String, Object> bom) {
        this.bom = bom;
        // Index all components before resolving forward references, including nested components.
        var ordered = new ArrayList<Map<String, Object>>();
        var subject = objectAt(bom, "metadata", "component");
        if (!subject.isEmpty()) {
            index(subject, ordered);
        }
        objects(bom, "components").forEach(fields -> index(fields, ordered));
        var dependencies = dependencies(bom);
        boolean supportsExtensions = "1.7".equals(bom.get("specVersion"));
        var result = new ArrayList<Component>(ordered.size());
        for (var fields : ordered) {
            var links = dependencies.getOrDefault(fields.get("bom-ref"), List.of());
            var component = Component.read(fields, links, byRef, supportsExtensions);
            result.add(component);
            if (component.certificate() != null) {
                index(component.certificate());
            }
        }
        components = List.copyOf(result);
    }

    private void index(Map<String, Object> fields, List<Map<String, Object>> ordered) {
        ordered.add(fields);
        if (fields.get("bom-ref") instanceof String ref && byRef.putIfAbsent(ref, fields) != null) {
            throw new IllegalArgumentException("Duplicate component bom-ref '" + ref + "'");
        }
        objects(fields, "components").forEach(child -> index(child, ordered));
    }

    private void index(Certificate cert) {
        issuerRefs.addAll(cert.issuerRefs());
        if (cert.ref() != null) {
            certificates.put(cert.ref(), cert);
        }
        if (cert.keyRef() != null) {
            certificatesByKey
                    .computeIfAbsent(cert.keyRef(), ignored -> new ArrayList<>())
                    .add(cert);
        }
    }

    @Nonnull
    public List<Component> components() {
        return components;
    }

    @Nonnull
    public Map<String, Object> bindings(@Nonnull Component component, @Nonnull LocalDate asOf) {
        var cert = component.certificate();
        var chain = CertificateChain.resolve(cert, certificates);
        return Map.of(
                "bom", bom,
                "component", component.fields(),
                "byRef", byRef,
                "dependsOn", component.dependsOn(),
                "asOf", asOf.toString(),
                "key", keyFields(component),
                "certificate", cert == null ? Map.of() : cert.fields(),
                "chain", chain.issuers(),
                "chainResolved", chain.resolved());
    }

    private Map<String, Object> keyFields(Component component) {
        if (component.key() == null) {
            return Map.of();
        }
        var subjects = certificatesByKey.getOrDefault(component.ref(), List.of());
        var fields = new HashMap<String, Object>();
        component.key().addFields(fields);
        fields.put(
                "issuesCertificates",
                subjects.stream().anyMatch(c -> issuerRefs.contains(c.ref())));
        fields.put("certificates", subjects.stream().map(Certificate::fields).toList());
        return fields;
    }
}
