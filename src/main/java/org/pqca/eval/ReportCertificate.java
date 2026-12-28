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

import static org.pqca.eval.CbomInventory.objectAt;
import static org.pqca.eval.CbomInventory.objects;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/** Issuer facts and outgoing links read once from a saved certificate component. */
record ReportCertificate(
        @Nonnull Map<String, Object> fields,
        @Nonnull List<String> issuerRefs,
        boolean selfSigned,
        boolean publicCa,
        @Nullable Map<String, Object> publicIssuer) {
    private static final Pattern SHA256 = Pattern.compile("[0-9a-fA-F]{64}");
    private static final String ID_PREFIX = "certificate@id:";

    static boolean isCertificate(@Nonnull Map<String, Object> component) {
        return "certificate".equals(objectAt(component, "cryptoProperties").get("assetType"));
    }

    @Nonnull
    static ReportCertificate read(
            @Nonnull CbomInventory inventory, @Nonnull CbomInventory.Component component) {
        // Only 1.7 labels issuer relationships. In 1.6 use certificate dependencies.
        var data = component.fields();
        var cert = objectAt(data, "cryptoProperties", "certificateProperties");
        var byRef = inventory.componentsByRef();
        boolean version17 = "1.7".equals(inventory.bom().get("specVersion"));
        var refs =
                version17
                        ? references(cert, "issuer")
                        : inventory.directDependenciesOf(component).stream()
                                .filter(ref -> isCertificate(byRef.getOrDefault(ref, Map.of())))
                                .distinct()
                                .toList();

        // Keep trust, program membership and CA authorization separate from issuer links.
        var roots = values(data, "rootPrograms");
        var intermediates = values(data, "intermediatePrograms");
        var fields = new HashMap<String, Object>();
        fields.put("name", cert.getOrDefault("subjectName", component.name()));
        fields.put("source", "scan");
        fields.put("trustAnchor", values(data, "trustAnchor").contains("true"));
        fields.put("rootPrograms", roots);
        fields.put("intermediatePrograms", intermediates);
        copy(data, fields, "bom-ref");
        copy(cert, fields, "notValidBefore", "notValidAfter");
        addFingerprint(fields, data, component.name());
        addConstraints(fields, cert);
        addSubjectKey(fields, cert, byRef);

        // A verified self-signature is recorded by the scanner. Equal names alone are insufficient.
        boolean selfSigned = values(data, "selfSigned").contains("true");
        return new ReportCertificate(
                Map.copyOf(fields),
                refs,
                selfSigned,
                !roots.isEmpty() || !intermediates.isEmpty(),
                refs.isEmpty() && !selfSigned ? publicIssuer(data, cert, version17) : null);
    }

    private static void addFingerprint(
            @Nonnull Map<String, Object> fields,
            @Nonnull Map<String, Object> data,
            @Nonnull String name) {
        // OpenSSL settings affect the ID. The 1.7 fingerprint only covers TBSCertificate.
        var hashes = values(data, "certificateSha256");
        if (hashes.isEmpty() && name.startsWith(ID_PREFIX)) {
            hashes = List.of(name.substring(ID_PREFIX.length()));
        }
        putFingerprint(fields, hashes);
    }

    private static void putFingerprint(
            @Nonnull Map<String, Object> fields, @Nonnull List<String> hashes) {
        if (hashes.size() == 1 && SHA256.matcher(hashes.getFirst()).matches()) {
            fields.put("sha256", hashes.getFirst().toLowerCase(Locale.ROOT));
        }
    }

    private static void addConstraints(
            @Nonnull Map<String, Object> fields, @Nonnull Map<String, Object> cert) {
        // CBOMkit writes the CA flag first, optionally followed by a path length.
        var flags =
                objects(cert, "certificateExtensions").stream()
                        .filter(e -> "basicConstraints".equals(e.get("commonExtensionName")))
                        .map(e -> (String) e.get("commonExtensionValue"))
                        .map(value -> value.split(",", 2)[0].strip())
                        .distinct()
                        .toList();

        // Missing or conflicting flags (including reports without extensions) stay unknown.
        boolean ca = flags.equals(List.of("CA:TRUE"));
        fields.put("ca", ca);
        fields.put("caKnown", ca || flags.equals(List.of("CA:FALSE")));
    }

    private static void addSubjectKey(
            @Nonnull Map<String, Object> fields,
            @Nonnull Map<String, Object> cert,
            @Nonnull Map<String, Map<String, Object>> byRef) {
        // The signature algorithm describes the parent key. Follow only the subject key here.
        var key = linked(cert, "subjectPublicKeyRef", "publicKey", byRef);
        var material = objectAt(key, "cryptoProperties", "relatedCryptoMaterialProperties");
        if (!"public-key".equals(material.get("type"))) {
            return;
        }
        copy(material, fields, "size");

        // A key size can be present even when its algorithm is unresolved.
        var algorithm = linked(material, "algorithmRef", "algorithm", byRef);
        var crypto = objectAt(algorithm, "cryptoProperties");
        if ("algorithm".equals(crypto.get("assetType"))) {
            fields.put("algorithm", algorithm.get("name"));
            copy(objectAt(crypto, "algorithmProperties"), fields, "curve", "ellipticCurve");
        }
    }

    @Nonnull
    private static Map<String, Object> linked(
            @Nonnull Map<String, Object> owner,
            @Nonnull String field,
            @Nonnull String role,
            @Nonnull Map<String, Map<String, Object>> byRef) {
        if (owner.get(field) instanceof String ref) {
            return byRef.getOrDefault(ref, Map.of());
        }

        // Some 1.7 writers supply only the typed relationship.
        var refs = references(owner, role);
        return refs.size() == 1 ? byRef.getOrDefault(refs.getFirst(), Map.of()) : Map.of();
    }

    @Nonnull
    private static List<String> references(
            @Nonnull Map<String, Object> owner, @Nonnull String role) {
        return objects(owner, "relatedCryptographicAssets").stream()
                .filter(link -> role.equals(link.get("type")))
                .map(link -> (String) link.get("ref"))
                .filter(ref -> ref != null && !ref.isBlank())
                .distinct()
                .toList();
    }

    @Nullable private static Map<String, Object> publicIssuer(
            @Nonnull Map<String, Object> data,
            @Nonnull Map<String, Object> cert,
            boolean version17) {
        // Earlier reports only supplied the combined programs. Never guess a program's role.
        var programs = values(data, "publicIssuerPrograms");
        if (programs.isEmpty()) {
            return null;
        }

        // A public program identifies the CA, but the report contains no scanned component.
        var issuer = new HashMap<String, Object>();
        issuer.put("source", "ccadb");
        issuer.put("name", cert.getOrDefault("issuerName", "Public issuer"));
        issuer.put("programs", programs);
        issuer.put("rootPrograms", values(data, "publicIssuerRootPrograms"));
        issuer.put("intermediatePrograms", values(data, "publicIssuerIntermediatePrograms"));
        issuer.put("trustAnchor", false);
        issuer.put("ca", true);
        issuer.put("caKnown", version17);

        // Several matching records describe one issuer key. Keep only unambiguous scalar facts.
        putFingerprint(issuer, values(data, "publicIssuerSha256"));
        var algorithms = values(data, "publicIssuerKeyAlgorithm");
        if (algorithms.size() == 1) {
            issuer.put("algorithm", algorithms.getFirst());
        }
        return Map.copyOf(issuer);
    }

    @Nonnull
    private static List<String> values(
            @Nonnull Map<String, Object> data, @Nonnull String property) {
        String name = "cbomkit:" + property;
        return objects(data, "properties").stream()
                .filter(p -> name.equals(p.get("name")))
                .map(p -> (String) p.get("value"))
                .filter(value -> value != null && !value.isBlank())
                .distinct()
                .toList();
    }

    private static void copy(
            @Nonnull Map<String, Object> source,
            @Nonnull Map<String, Object> target,
            @Nonnull String... keys) {
        for (String key : keys) {
            if (source.containsKey(key)) {
                target.put(key, source.get(key));
            }
        }
    }
}
