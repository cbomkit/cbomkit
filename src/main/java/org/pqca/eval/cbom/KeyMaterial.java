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

import jakarta.annotation.Nullable;

import java.util.Map;
import java.util.Set;

/** Related key material and its linked algorithm, exactly as recorded in the CBOM. */
public record KeyMaterial(
        @Nullable String algorithm,
        Map<String, Object> algorithmProperties,
        @Nullable Long size,
        String publicKeySha256) {
    private static final Set<String> TYPES =
            Set.of("key", "public-key", "private-key", "secret-key");

    @Nullable
    static KeyMaterial read(Map<String, Object> component, Map<String, Map<String, Object>> byRef) {
        var material = objectAt(component, "cryptoProperties", "relatedCryptoMaterialProperties");
        var type = material.getOrDefault("type", "");
        if (!TYPES.contains(type)) {
            return null;
        }
        var properties = new CryptoProperties(material);
        String ref = properties.reference("algorithmRef", "algorithm");
        var algorithm = byRef.getOrDefault(ref, Map.of());
        return new KeyMaterial(
                (String) algorithm.get("name"),
                objectAt(algorithm, "cryptoProperties", "algorithmProperties"),
                (Long) material.get("size"),
                "public-key".equals(type) ? properties.sha256() : "");
    }

    void addFields(Map<String, Object> fields) {
        fields.putAll(algorithmProperties);
        if (algorithm != null) {
            fields.put("algorithm", algorithm);
        }
        if (size != null) {
            fields.put("size", size);
        }
    }
}
