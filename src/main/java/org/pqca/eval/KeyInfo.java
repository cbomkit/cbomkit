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

import static org.pqca.eval.CbomContext.objectAt;
import static org.pqca.eval.CbomContext.objects;

import jakarta.annotation.Nullable;

import org.bouncycastle.asn1.x9.ECNamedCurveTable;

import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** The key's own algorithm, independent of the cipher protecting it or the issuer's signature. */
record KeyInfo(String name, String family, String curve, long bits, String publicKeySha256) {
    private static final Set<String> TYPES =
            Set.of("key", "public-key", "private-key", "secret-key");

    @Nullable
    static KeyInfo read(CbomContext.Component component, Map<String, Map<String, Object>> byRef) {
        var material = component.crypto("relatedCryptoMaterialProperties");
        String type = (String) material.getOrDefault("type", "");
        if (!TYPES.contains(type)) {
            return null;
        }
        String ref = reference(material, "algorithmRef", "algorithm");
        var algorithm = byRef.getOrDefault(ref, Map.of());
        var fields = objectAt(algorithm, "cryptoProperties", "algorithmProperties");
        return from(
                (String) algorithm.getOrDefault("name", ""),
                fields,
                ((Number) material.getOrDefault("size", 0L)).longValue(),
                type.equals("public-key") ? fingerprint(material) : "");
    }

    // The CCADB issuer property and older reports can supply just a mapper name.
    static KeyInfo named(String name) {
        return from(name, Map.of(), 0, "");
    }

    private static KeyInfo from(
            String name, Map<String, Object> fields, long bits, String fingerprint) {
        String family = (String) fields.getOrDefault("algorithmFamily", name);
        String curve =
                (String) fields.getOrDefault("curve", fields.getOrDefault("ellipticCurve", ""));
        if (name.startsWith("EC-")) {
            family = "EC";
            if (curve.isEmpty()) {
                curve = name.substring(3);
            }
        } else if (name.matches("(RSA|RSA-PSS|DSA)-[0-9]{1,9}")) {
            int dash = name.lastIndexOf('-');
            family = name.substring(0, dash);
            if (bits == 0) {
                bits = Long.parseLong(name.substring(dash + 1));
            }
        }
        curve = normalizeCurve(curve);
        if (bits == 0 && !curve.isBlank()) {
            var parameters = ECNamedCurveTable.getByName(curve);
            if (parameters != null) {
                bits = parameters.getCurve().getFieldSize();
            }
        }
        return new KeyInfo(name, family, curve, bits, fingerprint);
    }

    void addFields(Map<String, Object> fields) {
        fields.put("algorithm", name);
        fields.put("family", family);
        fields.put("curve", curve);
        fields.put("size", bits);
    }

    private static String normalizeCurve(String curve) {
        return switch (curve.toLowerCase(Locale.ROOT)) {
            case "nist/p-192", "p-192", "prime192v1" -> "secp192r1";
            case "nist/p-224", "p-224" -> "secp224r1";
            case "nist/p-256", "p-256", "prime256v1" -> "secp256r1";
            case "nist/p-384", "p-384" -> "secp384r1";
            case "nist/p-521", "p-521" -> "secp521r1";
            default -> curve;
        };
    }

    static String fingerprint(Map<String, Object> properties) {
        var fingerprint = objectAt(properties, "fingerprint");
        return "SHA-256".equals(fingerprint.get("alg"))
                ? (String) fingerprint.getOrDefault("content", "")
                : "";
    }

    @Nullable
    static String reference(Map<String, Object> properties, String field, String type) {
        if (properties.get(field) instanceof String ref) {
            return ref;
        }
        for (var link : objects(properties, "relatedCryptographicAssets")) {
            if (type.equals(link.get("type"))) {
                return (String) link.get("ref");
            }
        }
        return null;
    }
}
