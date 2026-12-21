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
package org.pqca.detect.keys;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.fasterxml.jackson.annotation.JsonSetter;
import com.fasterxml.jackson.annotation.Nulls;
import com.ibm.mapper.utils.DetectionLocation;

import io.fabric8.kubernetes.api.model.Config;
import io.fabric8.kubernetes.api.model.ConfigMap;
import io.fabric8.kubernetes.api.model.Secret;

import org.pqca.files.FileContent;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;
import org.yaml.snakeyaml.nodes.ScalarNode;
import org.yaml.snakeyaml.nodes.Tag;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Reads inline certificates and keys from Fabric8's Kubernetes models. SnakeYAML supplies
 * the source coordinates for each value, which the models themselves do not retain.
 */
final class KubernetesData {
    @Nonnull
    private static final JsonMapper MODELS =
            JsonMapper.builder()
                    .changeDefaultNullHandling(v -> JsonSetter.Value.construct(Nulls.SKIP, Nulls.SKIP))
                    .build();

    private KubernetesData() {}

    record Value(@Nonnull FileContent content, @Nonnull DetectionLocation location, int lastLine) {}

    @Nonnull
    static List<Value> in(@Nonnull FileContent file) {
        String text = file.text().orElse("");
        // Kubeconfigs often have no extension. Skip unrelated files before loading YAML.
        if (!looksLikeKubernetesData(text)) {
            return List.of();
        }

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
                || (text.contains("-data") && (text.contains("clusters") || text.contains("users")));
    }

    @Nonnull
    private static Collection<String> binaryFields(@Nullable Object document) {
        if (!(document instanceof Map<?, ?> resource)) {
            return List.of();
        }
        String kind = resource.get("kind") instanceof String name ? name : "";
        return switch (kind) {
            case "List" -> listFields(resource.get("items"), null);
            case "SecretList" -> listFields(resource.get("items"), "Secret");
            case "ConfigMapList" -> listFields(resource.get("items"), "ConfigMap");
            default -> resourceFields(resource, kind);
        };
    }

    @Nonnull
    private static List<String> listFields(@Nullable Object items, @Nullable String requiredKind) {
        if (!(items instanceof List<?> list)) {
            return List.of();
        }
        List<String> fields = new ArrayList<>();
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> resource)) {
                continue;
            }
            // Typed lists can omit kind on each item. Never override an explicit kind.
            Object kind = resource.containsKey("kind") ? resource.get("kind") : requiredKind;
            if (requiredKind != null && !requiredKind.equals(kind)) {
                continue;
            }
            if (kind instanceof String name && (name.equals("Secret") || name.equals("ConfigMap"))) {
                fields.addAll(resourceFields(resource, name));
            }
        }
        return fields;
    }

    @Nonnull
    private static Collection<String> resourceFields(@Nonnull Map<?, ?> resource, @Nonnull String kind) {
        try {
            return switch (kind) {
                case "Secret" -> MODELS.convertValue(resource, Secret.class).getData().values();
                case "ConfigMap" ->
                        MODELS.convertValue(resource, ConfigMap.class).getBinaryData().values();
                // A kubeconfig may omit kind and apiVersion.
                case "Config", "" -> kubeconfigValues(MODELS.convertValue(resource, Config.class));
                default -> List.of();
            };
        } catch (JacksonException | IllegalArgumentException malformed) {
            // A malformed resource does not invalidate later items or documents.
            return List.of();
        }
    }

    @Nonnull
    private static List<String> kubeconfigValues(@Nonnull Config config) {
        List<String> values = new ArrayList<>();
        for (var entry : config.getClusters()) {
            if (entry.getCluster() != null) {
                values.add(entry.getCluster().getCertificateAuthorityData());
            }
        }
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
            locations.clear();
            return selected;
        }
    }
}
