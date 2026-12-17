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

import static org.pqca.eval.CbomContext.objects;

import jakarta.annotation.Nullable;

import org.pqca.eval.CbomContext.Component;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Index certificate facts and follow only issuer links already established by the scanner. */
final class CryptoInventory {
    private final Map<Component, KeyInfo> keys = new HashMap<>();
    private final Map<Component, Certificate> certificates = new HashMap<>();
    private final Map<String, List<Map<String, Object>>> certificatesByKey = new HashMap<>();
    private final Set<String> issuerKeys = new HashSet<>();
    private final Map<Component, List<Certificate>> issuers = new HashMap<>();

    CryptoInventory(
            List<Component> components,
            Map<String, Map<String, Object>> fields,
            Map<String, List<String>> dependencies,
            boolean supportsExtensions) {
        var keyRefs = new HashMap<String, KeyInfo>();
        var byRef = new HashMap<String, Certificate>();
        for (var component : components) {
            KeyInfo key = KeyInfo.read(component, fields);
            if (key != null) {
                keys.put(component, key);
                if (component.ref() != null) {
                    keyRefs.put(component.ref(), key);
                }
            }
        }
        for (var component : components) {
            if (!"certificate".equals(component.crypto().get("assetType"))) {
                continue;
            }
            var properties = component.crypto("certificateProperties");
            String ref = KeyInfo.reference(properties, "subjectPublicKeyRef", "publicKey");
            var cert =
                    Certificate.read(
                            component, properties, ref, keyRefs.get(ref), supportsExtensions);
            certificates.put(component, cert);
            if (component.ref() != null) {
                byRef.put(component.ref(), cert);
            }
            if (ref != null) {
                certificatesByKey
                        .computeIfAbsent(ref, ignored -> new ArrayList<>())
                        .add(cert.fields);
            }
        }
        for (var cert : certificates.values()) {
            var refs =
                    new LinkedHashSet<>(dependencies.getOrDefault(cert.component.ref(), List.of()));
            for (var link : objects(cert.properties, "relatedCryptographicAssets")) {
                if ("issuer".equals(link.get("type"))) {
                    refs.add((String) link.get("ref"));
                }
            }
            var parents = new ArrayList<Certificate>();
            for (String ref : refs) {
                var issuer = byRef.get(ref);
                if (issuer != null) {
                    if (issuer.keyRef != null) {
                        issuerKeys.add(issuer.keyRef);
                    }
                    parents.add(issuer);
                }
            }
            issuers.put(cert.component, parents);
        }
    }

    @Nullable
    Certificate certificate(Component component) {
        return certificates.get(component);
    }

    @Nullable
    KeyInfo key(Component component) {
        var cert = certificate(component);
        return cert == null ? keys.get(component) : cert.key;
    }

    Map<String, Object> keyFields(Component component) {
        var key = keys.get(component);
        if (key == null) {
            return Map.of();
        }
        var fields = new HashMap<String, Object>();
        key.addFields(fields);
        fields.put("issuesCertificates", issuerKeys.contains(component.ref()));
        fields.put("certificates", certificatesByKey.getOrDefault(component.ref(), List.of()));
        return fields;
    }

    record Certificate(
            Component component,
            Map<String, Object> properties,
            @Nullable String keyRef,
            @Nullable KeyInfo key,
            Map<String, Object> fields) {
        static Certificate read(
                Component component,
                Map<String, Object> properties,
                @Nullable String ref,
                @Nullable KeyInfo key,
                boolean supportsExtensions) {
            boolean isPublic =
                    !component.properties("cbomkit:rootPrograms").isEmpty()
                            || !component.properties("cbomkit:intermediatePrograms").isEmpty();
            var fields = new HashMap<String, Object>();
            fields.put("name", component.name());
            fields.put("ca", extension(properties, "basicConstraints").contains("CA:TRUE"));
            fields.put("caKnown", supportsExtensions);
            fields.put("public", isPublic);
            fields.put("keyUsage", extension(properties, "keyUsage"));
            fields.put("extendedKeyUsage", extension(properties, "extendedKeyUsage"));
            for (String date : List.of("notValidBefore", "notValidAfter")) {
                if (properties.containsKey(date)) {
                    fields.put(date, properties.get(date));
                }
            }
            if (key != null) {
                key.addFields(fields);
            }
            return new Certificate(component, properties, ref, key, fields);
        }

        private static List<String> extension(Map<String, Object> properties, String name) {
            return objects(properties, "certificateExtensions").stream()
                    .filter(field -> name.equals(field.get("commonExtensionName")))
                    .flatMap(
                            field ->
                                    Arrays.stream(
                                            ((String) field.get("commonExtensionValue"))
                                                    .split(",")))
                    .map(String::strip)
                    .toList();
        }

        boolean terminal() {
            return properties.get("subjectName") instanceof String subject
                            && !subject.isBlank()
                            && subject.equals(properties.get("issuerName"))
                    || component.properties("cbomkit:trustAnchor").contains("true")
                    || Boolean.TRUE.equals(fields.get("public"));
        }

        boolean matchesFingerprint(String sha256) {
            return sha256.equalsIgnoreCase(KeyInfo.fingerprint(properties))
                    || component.name().equalsIgnoreCase("certificate@id:" + sha256);
        }
    }

    private static Map<String, Object> publicIssuer(String name, @Nullable String algorithm) {
        var result = new HashMap<String, Object>();
        result.put("name", name);
        result.put("ca", true);
        result.put("caKnown", true);
        result.put("public", true);
        if (algorithm != null) {
            KeyInfo.named(algorithm).addFields(result);
        }
        return result;
    }

    record Chain(List<Map<String, Object>> issuers, boolean resolved) {}

    /** Nearest first, including all cross-signs once. Never count the subject as its own issuer. */
    Chain chain(Component component) {
        var start = certificate(component);
        if (start == null) {
            return new Chain(List.of(), false);
        }
        var chain = new ArrayList<Map<String, Object>>();
        var pending = new ArrayDeque<Certificate>();
        var seen = new HashSet<Component>();
        pending.add(start);
        seen.add(component);
        boolean reachedTerminal = false;
        boolean incomplete = false;
        while (!pending.isEmpty()) {
            var current = pending.remove();
            var parents = issuers.get(current.component);
            for (var issuer : parents) {
                if (seen.add(issuer.component)) {
                    chain.add(issuer.fields);
                    pending.add(issuer);
                }
            }
            // #420 records a verified, unscanned issuer on the child, without a synthetic
            // component.
            if (!current.component.properties("cbomkit:publicIssuerPrograms").isEmpty()) {
                var algorithms = current.component.properties("cbomkit:publicIssuerKeyAlgorithm");
                String name =
                        (String) current.properties.getOrDefault("issuerName", "Public issuer");
                if (algorithms.isEmpty()) {
                    chain.add(publicIssuer(name, null));
                } else {
                    for (String algorithm : algorithms) {
                        chain.add(publicIssuer(name, algorithm));
                    }
                }
                reachedTerminal = true;
            } else if (current.terminal()) {
                reachedTerminal = true;
            } else if (parents.isEmpty()) {
                incomplete = true;
            }
        }
        return new Chain(chain, reachedTerminal && !incomplete);
    }
}
