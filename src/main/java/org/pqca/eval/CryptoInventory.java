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

import java.time.Instant;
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
    private final Set<String> signingKeys = new HashSet<>();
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
                    new Certificate(
                            component, properties, ref, keyRefs.get(ref), supportsExtensions);
            certificates.put(component, cert);
            if (component.ref() != null) {
                byRef.put(component.ref(), cert);
            }
            if (cert.has("keyUsage", "keyCertSign")
                    || cert.has("extendedKeyUsage", "codeSigning")
                    || cert.has("extendedKeyUsage", "tokenSigning")) {
                signingKeys.add(ref);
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
                    signingKeys.add(issuer.keyRef);
                    parents.add(issuer);
                }
            }
            issuers.put(cert.component, parents);
        }
        signingKeys.remove(null);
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

    boolean signs(Component component) {
        return signingKeys.contains(component.ref())
                || component.occurrences().stream()
                        .map(o -> o.getOrDefault("additionalContext", ""))
                        .anyMatch(
                                Set.of("OpenSSH signing CA key", "codeSigning", "tokenSigning")
                                        ::contains);
    }

    record Certificate(
            Component component,
            Map<String, Object> properties,
            @Nullable String keyRef,
            @Nullable KeyInfo key,
            boolean supportsExtensions) {
        boolean has(String extension, String value) {
            for (var field : objects(properties, "certificateExtensions")) {
                if (extension.equals(field.get("commonExtensionName"))) {
                    String values = (String) field.get("commonExtensionValue");
                    if (Arrays.stream(values.split(","))
                            .map(String::strip)
                            .anyMatch(value::equals)) {
                        return true;
                    }
                }
            }
            return false;
        }

        boolean ca() {
            return has("basicConstraints", "CA:TRUE");
        }

        boolean isPublic() {
            return !component.properties("cbomkit:rootPrograms").isEmpty()
                    || !component.properties("cbomkit:intermediatePrograms").isEmpty();
        }

        boolean terminal() {
            return properties.get("subjectName") instanceof String subject
                            && !subject.isBlank()
                            && subject.equals(properties.get("issuerName"))
                    || component.properties("cbomkit:trustAnchor").contains("true")
                    || isPublic();
        }

        @Nullable
        Instant time(String field) {
            return properties.get(field) instanceof String value ? Instant.parse(value) : null;
        }

        boolean matchesFingerprint(String sha256) {
            return sha256.equalsIgnoreCase(KeyInfo.fingerprint(properties))
                    || component.name().equalsIgnoreCase("certificate@id:" + sha256);
        }
    }

    record Issuer(
            String name, boolean ca, boolean caKnown, boolean isPublic, @Nullable KeyInfo key) {
        Map<String, Object> fields() {
            var result = new HashMap<String, Object>();
            result.put("name", name);
            result.put("ca", ca);
            result.put("caKnown", caKnown);
            result.put("public", isPublic);
            if (key != null) {
                result.put("algorithm", key.name());
                result.put("curve", key.curve());
                result.put("size", key.bits());
            }
            return result;
        }
    }

    record Chain(List<Issuer> issuers, boolean resolved) {}

    /** Nearest first, including all cross-signs once. Never count the subject as its own issuer. */
    Chain chain(Component component) {
        var start = certificate(component);
        if (start == null) {
            return new Chain(List.of(), false);
        }
        var chain = new ArrayList<Issuer>();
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
                    chain.add(
                            new Issuer(
                                    issuer.component.name(),
                                    issuer.ca(),
                                    issuer.supportsExtensions,
                                    issuer.isPublic(),
                                    issuer.key));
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
                    chain.add(new Issuer(name, true, true, true, null));
                } else {
                    for (String algorithm : algorithms) {
                        chain.add(new Issuer(name, true, true, true, KeyInfo.named(algorithm)));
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
