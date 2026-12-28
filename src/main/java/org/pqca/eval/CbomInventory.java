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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Index a validated inventory once for traversal, reference lookups and direct dependencies. */
final class CbomInventory {
    @Nonnull private final Map<String, Object> bom;
    @Nonnull private final List<Component> components = new ArrayList<>();
    @Nonnull private final Map<String, Map<String, Object>> componentsByRef = new HashMap<>();
    @Nonnull private final Map<String, List<String>> dependencies = new HashMap<>();
    @Nonnull private final Map<String, ReportCertificate> certificates = new HashMap<>();

    /** A view of the component's original fields, including any occurrence evidence. */
    record Component(@Nonnull Map<String, Object> fields) {
        @Nullable String ref() {
            return (String) fields.get("bom-ref");
        }

        @Nonnull
        String name() {
            return (String) fields.get("name");
        }

        @Nonnull
        List<Map<String, Object>> occurrences() {
            return objects(objectAt(fields, "evidence"), "occurrences");
        }
    }

    CbomInventory(@Nonnull Map<String, Object> bom) {
        // Visit the subject before the components listed at the top level.
        this.bom = bom;
        var subject = objectAt(bom, "metadata", "component");
        if (!subject.isEmpty()) {
            indexComponent(subject);
        }
        objects(bom, "components").forEach(this::indexComponent);

        // Collect direct dependencies from every edge for the same source.
        for (var edge : objects(bom, "dependencies")) {
            if (edge.get("dependsOn") instanceof List<?> targets) {
                String ref = (String) edge.get("ref");
                var direct = dependencies.computeIfAbsent(ref, ignored -> new ArrayList<>());
                targets.forEach(target -> direct.add((String) target));
            }
        }
        dependencies.replaceAll((ref, targets) -> List.copyOf(targets));

        // Resolve issuer and subject-key references only after all components are indexed.
        for (var component : components) {
            if (component.ref() != null && ReportCertificate.isCertificate(component.fields())) {
                certificates.put(component.ref(), ReportCertificate.read(this, component));
            }
        }
    }

    // Schema validation guarantees these shapes. Defaults apply only to traversal.
    @Nonnull
    @SuppressWarnings("unchecked")
    static Map<String, Object> objectAt(
            @Nonnull Map<String, Object> parent, @Nonnull String... path) {
        for (String key : path) {
            parent = (Map<String, Object>) parent.getOrDefault(key, Map.of());
        }
        return parent;
    }

    @Nonnull
    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> objects(
            @Nonnull Map<String, Object> parent, @Nonnull String key) {
        return (List<Map<String, Object>>) parent.getOrDefault(key, List.of());
    }

    private void indexComponent(@Nonnull Map<String, Object> fields) {
        // Keep traversal order even for components without a reference.
        var component = new Component(fields);
        components.add(component);

        // A policy lookup by reference must identify a single component.
        String ref = component.ref();
        if (ref != null && componentsByRef.putIfAbsent(ref, fields) != null) {
            throw new IllegalArgumentException("Duplicate component bom-ref '" + ref + "'");
        }

        objects(fields, "components").forEach(this::indexComponent);
    }

    @Nonnull
    List<Component> components() {
        return Collections.unmodifiableList(components);
    }

    @Nonnull
    Map<String, Object> bom() {
        return bom;
    }

    @Nonnull
    Map<String, Map<String, Object>> componentsByRef() {
        return Collections.unmodifiableMap(componentsByRef);
    }

    @Nonnull
    List<String> directDependenciesOf(@Nonnull Component component) {
        return dependencies.getOrDefault(component.ref(), List.of());
    }

    @Nonnull
    List<Map<String, Object>> chainsOf(@Nonnull Component component) {
        if (!ReportCertificate.isCertificate(component.fields())) {
            return List.of();
        }

        // An unreferenced subject can still have outgoing CycloneDX 1.7 issuer links.
        var subject =
                component.ref() == null
                        ? ReportCertificate.read(this, component)
                        : certificates.get(component.ref());
        return CertificateChains.of(subject, certificates);
    }
}
