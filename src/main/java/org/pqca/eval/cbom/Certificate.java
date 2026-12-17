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

import static org.pqca.eval.cbom.CbomJson.objectAt;
import static org.pqca.eval.cbom.CbomJson.objects;

import jakarta.annotation.Nullable;

import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/** Certificate facts and links taken from the saved report. */
public record Certificate(
        @Nullable String ref,
        String sha256,
        @Nullable String keyRef,
        @Nullable KeyMaterial subjectKey,
        List<String> issuerRefs,
        boolean terminal,
        List<Map<String, Object>> publicIssuers,
        Map<String, Object> fields) {
    static boolean isCertificate(Map<String, Object> component) {
        return "certificate".equals(objectAt(component, "cryptoProperties").get("assetType"));
    }

    static Certificate read(
            Map<String, Object> component,
            List<String> dependencies,
            Map<String, Map<String, Object>> byRef,
            boolean supportsExtensions) {
        var cert = objectAt(component, "cryptoProperties", "certificateProperties");
        var properties = new CryptoProperties(cert);
        String keyRef = properties.reference("subjectPublicKeyRef", "publicKey");
        var key = KeyMaterial.read(byRef.getOrDefault(keyRef, Map.of()), byRef);
        var issuers = new LinkedHashSet<>(dependencies);
        issuers.addAll(properties.references("issuer"));
        issuers.removeIf(ref -> !isCertificate(byRef.getOrDefault(ref, Map.of())));
        boolean isPublic =
                !values(component, "cbomkit:rootPrograms").isEmpty()
                        || !values(component, "cbomkit:intermediatePrograms").isEmpty();
        boolean selfIssued =
                cert.get("subjectName") instanceof String subject
                        && !subject.isBlank()
                        && subject.equals(cert.get("issuerName"));
        var publicIssuers = publicIssuers(component, cert);
        boolean terminal =
                selfIssued
                        || isPublic
                        || !publicIssuers.isEmpty()
                        || values(component, "cbomkit:trustAnchor").contains("true");
        return new Certificate(
                (String) component.get("bom-ref"),
                properties.sha256(),
                keyRef,
                key,
                List.copyOf(issuers),
                terminal,
                publicIssuers,
                fields((String) component.get("name"), cert, key, isPublic, supportsExtensions));
    }

    private static Map<String, Object> fields(
            String name,
            Map<String, Object> cert,
            @Nullable KeyMaterial key,
            boolean isPublic,
            boolean supportsExtensions) {
        var fields = new HashMap<String, Object>();
        fields.put("name", name);
        fields.put("ca", extension(cert, "basicConstraints").contains("CA:TRUE"));
        fields.put("caKnown", supportsExtensions);
        fields.put("public", isPublic);
        fields.put("keyUsage", extension(cert, "keyUsage"));
        fields.put("extendedKeyUsage", extension(cert, "extendedKeyUsage"));
        for (String date : List.of("notValidBefore", "notValidAfter")) {
            if (cert.containsKey(date)) {
                fields.put(date, cert.get(date));
            }
        }
        if (key != null) {
            key.addFields(fields);
        }
        return Map.copyOf(fields);
    }

    private static List<String> extension(Map<String, Object> cert, String name) {
        return objects(cert, "certificateExtensions").stream()
                .filter(field -> name.equals(field.get("commonExtensionName")))
                .flatMap(
                        field ->
                                Arrays.stream(
                                        ((String) field.get("commonExtensionValue")).split(",")))
                .map(String::strip)
                .toList();
    }

    private static List<String> values(Map<String, Object> component, String name) {
        return objects(component, "properties").stream()
                .filter(p -> name.equals(p.get("name")))
                .map(p -> (String) p.get("value"))
                .filter(value -> value != null && !value.isBlank())
                .toList();
    }

    // The scanner records verified, unscanned issuers as properties on the child.
    private static List<Map<String, Object>> publicIssuers(
            Map<String, Object> component, Map<String, Object> cert) {
        if (values(component, "cbomkit:publicIssuerPrograms").isEmpty()) {
            return List.of();
        }
        String name = (String) cert.getOrDefault("issuerName", "Public issuer");
        var algorithms = values(component, "cbomkit:publicIssuerKeyAlgorithm");
        var issuer =
                Map.<String, Object>of("name", name, "ca", true, "caKnown", true, "public", true);
        if (algorithms.isEmpty()) {
            return List.of(issuer);
        }
        return algorithms.stream()
                .map(
                        algorithm -> {
                            var fields = new HashMap<>(issuer);
                            fields.put("algorithm", algorithm);
                            return Map.copyOf(fields);
                        })
                .toList();
    }
}
