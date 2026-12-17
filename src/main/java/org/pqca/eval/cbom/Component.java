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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import java.util.List;
import java.util.Map;

/** The original component, its direct dependencies and its cryptographic asset, if any. */
public record Component(
        @Nonnull Map<String, Object> fields,
        @Nonnull List<String> dependsOn,
        @Nullable KeyMaterial key,
        @Nullable Certificate certificate) {

    static Component read(
            Map<String, Object> fields,
            List<String> dependsOn,
            Map<String, Map<String, Object>> byRef,
            boolean supportsExtensions) {
        if (Certificate.isCertificate(fields)) {
            var cert = Certificate.read(fields, dependsOn, byRef, supportsExtensions);
            return new Component(fields, dependsOn, null, cert);
        }
        return new Component(fields, dependsOn, KeyMaterial.read(fields, byRef), null);
    }

    @Nullable
    public String ref() {
        return (String) fields.get("bom-ref");
    }

    @Nonnull
    public String name() {
        return (String) fields.get("name");
    }

    @Nonnull
    public List<Map<String, Object>> occurrences() {
        return objects(objectAt(fields, "evidence"), "occurrences");
    }

    public boolean matchesCertificate(String sha256) {
        return certificate != null
                && (sha256.equalsIgnoreCase(certificate.sha256())
                        || name().equalsIgnoreCase("certificate@id:" + sha256));
    }

    public boolean matchesPublicKey(String sha256) {
        var publicKey = certificate == null ? key : certificate.subjectKey();
        return publicKey != null && sha256.equalsIgnoreCase(publicKey.publicKeySha256());
    }
}
