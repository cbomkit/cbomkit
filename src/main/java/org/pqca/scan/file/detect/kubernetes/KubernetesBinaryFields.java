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
package org.pqca.scan.file.detect.kubernetes;

import com.fasterxml.jackson.annotation.JsonSetter;
import com.fasterxml.jackson.annotation.Nulls;
import io.fabric8.kubernetes.api.model.Config;
import io.fabric8.kubernetes.api.model.ConfigMap;
import io.fabric8.kubernetes.api.model.ConfigMapList;
import io.fabric8.kubernetes.api.model.KubernetesList;
import io.fabric8.kubernetes.api.model.KubernetesResourceList;
import io.fabric8.kubernetes.api.model.Secret;
import io.fabric8.kubernetes.api.model.SecretList;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/** Selects base64 fields from Kubernetes resources and kubeconfigs using Fabric8 models. */
final class KubernetesBinaryFields {
    @Nonnull
    private static final JsonMapper MODELS =
            JsonMapper.builder()
                    .changeDefaultNullHandling(
                            v -> JsonSetter.Value.construct(Nulls.SKIP, Nulls.SKIP))
                    .build();

    private KubernetesBinaryFields() {}

    /** Keep the original string instances so the parser can recover each field's location. */
    @Nonnull
    static Collection<String> valuesIn(@Nullable Object document) {
        if (!(document instanceof Map<?, ?> resource)) {
            return List.of();
        }

        // The resource kind determines which fields contain binary data.
        String kind = resource.get("kind") instanceof String name ? name : "";
        try {
            return switch (kind) {
                case "Secret" -> MODELS.convertValue(resource, Secret.class).getData().values();
                case "ConfigMap" ->
                        MODELS.convertValue(resource, ConfigMap.class).getBinaryData().values();
                case "List" -> listValues(MODELS.convertValue(resource, KubernetesList.class));
                case "SecretList" -> listValues(MODELS.convertValue(resource, SecretList.class));
                case "ConfigMapList" ->
                        listValues(MODELS.convertValue(resource, ConfigMapList.class));
                // A kubeconfig may omit kind and apiVersion.
                case "Config", "" -> kubeconfigValues(MODELS.convertValue(resource, Config.class));
                default -> List.of();
            };
        } catch (JacksonException | IllegalArgumentException malformed) {
            // A malformed resource or list does not invalidate later documents in the same file.
            return List.of();
        }
    }

    @Nonnull
    private static List<String> listValues(@Nonnull KubernetesResourceList<?> list) {
        // Fabric8 can return RawExtension for untyped items in a generic List.
        List<String> values = new ArrayList<>();
        for (Object item : list.getItems()) {
            if (item instanceof Secret secret) {
                values.addAll(secret.getData().values());
            } else if (item instanceof ConfigMap config) {
                values.addAll(config.getBinaryData().values());
            }
        }

        return values;
    }

    @Nonnull
    private static List<String> kubeconfigValues(@Nonnull Config config) {
        // Collect the CA material embedded in cluster definitions.
        List<String> values = new ArrayList<>();
        for (var entry : config.getClusters()) {
            if (entry.getCluster() != null) {
                values.add(entry.getCluster().getCertificateAuthorityData());
            }
        }

        // User entries can embed both a client certificate and its private key.
        for (var entry : config.getUsers()) {
            if (entry.getUser() != null) {
                values.add(entry.getUser().getClientCertificateData());
                values.add(entry.getUser().getClientKeyData());
            }
        }

        return values;
    }
}
