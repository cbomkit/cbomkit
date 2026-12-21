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
package org.pqca.scan.file.detect.material;

import com.fasterxml.jackson.annotation.JsonSetter;
import com.fasterxml.jackson.annotation.Nulls;
import com.ibm.mapper.utils.DetectionLocation;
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
import java.util.Base64;
import java.util.Collection;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.pqca.scan.file.detect.FileContent;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;
import org.yaml.snakeyaml.nodes.ScalarNode;
import org.yaml.snakeyaml.nodes.Tag;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads inline certificates and keys from Fabric8's Kubernetes models. SnakeYAML supplies the
 * source coordinates for each value, which the models themselves do not retain.
 */
final class KubernetesData {
    @Nonnull
    private static final JsonMapper MODELS =
            JsonMapper.builder()
                    .changeDefaultNullHandling(
                            v -> JsonSetter.Value.construct(Nulls.SKIP, Nulls.SKIP))
                    .build();

    private KubernetesData() {}

    record Value(@Nonnull FileContent content, @Nonnull DetectionLocation location, int lastLine) {}

    @Nonnull
    static List<Value> in(@Nonnull FileContent file) {
        // Kubeconfigs often have no extension. Skip unrelated files before loading YAML.
        String text = file.text().orElse("");
        if (!looksLikeKubernetesData(text)) {
            return List.of();
        }

        // Match parsed field values back to their original YAML locations.
        var sources = new SourceLocations(loaderOptions(file));
        List<Value> values = new ArrayList<>();
        try {
            for (Object document : new Yaml(sources).loadAll(text)) {
                for (ScalarNode field : sources.forDocument(binaryFields(document))) {
                    decode(file, field).ifPresent(values::add);
                }
            }
        } catch (YAMLException | IllegalArgumentException malformed) {
            // Keep earlier documents. The parser's diagnostics can include secret values.
        }

        return values;
    }

    private static boolean looksLikeKubernetesData(@Nonnull String text) {
        return (text.contains("Secret") && text.contains("data"))
                || text.contains("binaryData")
                || (text.contains("-data")
                        && (text.contains("clusters") || text.contains("users")));
    }

    @Nonnull
    private static Collection<String> binaryFields(@Nullable Object document) {
        if (!(document instanceof Map<?, ?> resource)) {
            return List.of();
        }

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

    @Nonnull
    private static Optional<Value> decode(@Nonnull FileContent file, @Nonnull ScalarNode field) {
        // Folded YAML scalars may contain whitespace between base64 characters.
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(field.getValue().replaceAll("\\s+", ""));
        } catch (IllegalArgumentException malformed) {
            return Optional.empty();
        }
        if (decoded.length == 0) {
            return Optional.empty();
        }

        // SnakeYAML marks are zero-based and the end is exclusive. A block can end at the
        // start of the next field, whose line must remain available to other detectors.
        var start = field.getStartMark();
        var end = field.getEndMark();
        var location = file.location(start.getLine() + 1, start.getColumn());
        int lastLine = end.getLine() + 1;
        if (end.getColumn() == 0) {
            lastLine--;
        }

        var content = FileContent.ofBytes(file.path(), decoded);
        return Optional.of(new Value(content, location, lastLine));
    }

    @Nonnull
    private static LoaderOptions loaderOptions(@Nonnull FileContent file) {
        // Limit construction to the input size and disable collection aliases.
        var options = new LoaderOptions();
        options.setMaxAliasesForCollections(0);
        options.setCodePointLimit(file.bytes().length);
        options.setWarnOnDuplicateKeys(false);
        options.setWrappedToRootException(true); // Treat invalid YAML tags as parse errors.
        return options;
    }

    /** In-memory binding retains the original strings. Equal text can occur on different lines. */
    private static final class SourceLocations extends SafeConstructor {
        @Nonnull private final Map<String, ScalarNode> locations = new IdentityHashMap<>();

        private SourceLocations(@Nonnull LoaderOptions options) {
            super(options);

            // Keep !!binary as text until we know it belongs to a supported field.
            yamlConstructors.put(Tag.BINARY, yamlConstructors.get(Tag.STR));
        }

        @Override
        @Nonnull
        protected String constructScalar(@Nonnull ScalarNode node) {
            String value = super.constructScalar(node);
            locations.put(value, node);
            return value;
        }

        @Nonnull
        private List<ScalarNode> forDocument(@Nonnull Collection<String> fields) {
            List<ScalarNode> selected = new ArrayList<>();
            for (String field : fields) {
                // YAML aliases share a source location. Include each physical value just once.
                ScalarNode node = locations.remove(field);
                if (node != null) {
                    selected.add(node);
                }
            }

            // Discard unrelated scalars before reading the next document.
            locations.clear();
            return selected;
        }
    }
}
