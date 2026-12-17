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

import java.util.List;
import java.util.Map;

/** References and fingerprints shared by certificates and related cryptographic material. */
record CryptoProperties(Map<String, Object> fields) {
    List<String> references(String type) {
        return objects(fields, "relatedCryptographicAssets").stream()
                .filter(link -> type.equals(link.get("type")))
                .map(link -> (String) link.get("ref"))
                .toList();
    }

    @Nullable
    String reference(String field, String type) {
        if (fields.get(field) instanceof String ref) {
            return ref;
        }
        var refs = references(type);
        return refs.isEmpty() ? null : refs.getFirst();
    }

    String sha256() {
        var fingerprint = objectAt(fields, "fingerprint");
        return "SHA-256".equals(fingerprint.get("alg"))
                ? (String) fingerprint.getOrDefault("content", "")
                : "";
    }
}
