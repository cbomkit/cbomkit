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

import com.ibm.mapper.utils.DetectionLocation;

import org.pqca.files.FileContent;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.error.YAMLException;
import org.yaml.snakeyaml.nodes.MappingNode;
import org.yaml.snakeyaml.nodes.Node;
import org.yaml.snakeyaml.nodes.ScalarNode;
import org.yaml.snakeyaml.nodes.SequenceNode;

import java.io.StringReader;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Unwrap only the Kubernetes fields that contain base64, retaining the source scalar's location. */
final class KubernetesData {
    private KubernetesData() {}

    record Value(@Nonnull FileContent content, @Nonnull DetectionLocation location, int lastLine) {}

    @Nonnull
    static List<Value> in(@Nonnull FileContent file) {
        String text = file.text().orElse("");
        // A kubeconfig often has no extension. Avoid parsing unrelated files as YAML.
        if (!(text.contains("Secret") && text.contains("data"))
                && !text.contains("binaryData")
                && !text.contains("certificate-authority-data")
                && !text.contains("client-certificate-data")
                && !text.contains("client-key-data")) {
            return List.of();
        }

        var options = new LoaderOptions();
        options.setMaxAliasesForCollections(0);
        options.setCodePointLimit(file.bytes().length);
        List<Value> objects = new ArrayList<>();
        try {
            // Compose nodes only: never instantiate types named by tags in the scanned file.
            for (Node document : new Yaml(options).composeAll(new StringReader(text))) {
                for (ScalarNode value : values(document)) {
                    decode(file, value, objects);
                }
            }
        } catch (YAMLException | IllegalArgumentException malformed) {
            // Keep earlier documents. The parser's diagnostics can include secret values.
        }
        return objects;
    }

    @Nonnull
    private static Set<ScalarNode> values(@Nonnull Node document) {
        Set<ScalarNode> values = new LinkedHashSet<>();
        Node kind = field(document, "kind");
        String type = kind instanceof ScalarNode scalar ? scalar.getValue() : "";
        switch (type) {
            case "Secret", "ConfigMap" -> {
                Node data = field(document, type.equals("Secret") ? "data" : "binaryData");
                if (data instanceof MappingNode mapping) {
                    for (var entry : mapping.getValue()) {
                        if (entry.getValueNode() instanceof ScalarNode value) {
                            values.add(value);
                        }
                    }
                }
            }
            case "Config", "" -> {
                // kubeconfig's kind is optional.
                if (field(document, "clusters") instanceof SequenceNode clusters) {
                    for (Node item : clusters.getValue()) {
                        Node cluster = field(item, "cluster");
                        if (field(cluster, "certificate-authority-data") instanceof ScalarNode ca) {
                            values.add(ca);
                        }
                    }
                }
                if (field(document, "users") instanceof SequenceNode users) {
                    for (Node item : users.getValue()) {
                        Node user = field(item, "user");
                        if (field(user, "client-certificate-data") instanceof ScalarNode cert) {
                            values.add(cert);
                        }
                        if (field(user, "client-key-data") instanceof ScalarNode key) {
                            values.add(key);
                        }
                    }
                }
            }
        }
        return values;
    }

    @Nullable
    private static Node field(@Nullable Node node, @Nonnull String name) {
        if (node instanceof MappingNode mapping) {
            for (var entry : mapping.getValue()) {
                if (entry.getKeyNode() instanceof ScalarNode key && name.equals(key.getValue())) {
                    return entry.getValueNode();
                }
            }
        }
        return null;
    }

    private static void decode(
            @Nonnull FileContent file, @Nonnull ScalarNode value, @Nonnull List<Value> objects) {
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(value.getValue().replaceAll("\\s+", ""));
        } catch (IllegalArgumentException malformed) {
            return;
        }
        if (decoded.length == 0) {
            return;
        }
        var start = value.getStartMark();
        var end = value.getEndMark();
        var location = file.location(start.getLine() + 1, start.getColumn());
        int lastLine = end.getLine() + (end.getColumn() == 0 ? 0 : 1);
        objects.add(new Value(FileContent.ofBytes(file.path(), decoded), location, lastLine));
    }
}
