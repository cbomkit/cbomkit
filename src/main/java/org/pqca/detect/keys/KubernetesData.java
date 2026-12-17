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
import org.yaml.snakeyaml.nodes.NodeTuple;
import org.yaml.snakeyaml.nodes.ScalarNode;
import org.yaml.snakeyaml.nodes.SequenceNode;

import java.io.StringReader;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Decodes base64 fields in Kubernetes manifests and kubeconfig files.
 * For example, a Secret's {@code data.tls.crt} can hold a whole PEM chain. Every certificate
 * in that chain points back to the same base64 value in the manifest.
 */
final class KubernetesData {
    @Nonnull private static final String CA_DATA = "certificate-authority-data";
    @Nonnull private static final String CLIENT_CERT_DATA = "client-certificate-data";
    @Nonnull private static final String CLIENT_KEY_DATA = "client-key-data";

    private KubernetesData() {}

    record Value(@Nonnull FileContent content, @Nonnull DetectionLocation location, int lastLine) {}

    @Nonnull
    static List<Value> in(@Nonnull FileContent file) {
        String text = file.text().orElse("");
        if (!looksLikeKubernetesData(text)) {
            return List.of();
        }

        List<Value> values = new ArrayList<>();
        try {
            for (Node document : documents(text, file.bytes().length)) {
                for (ScalarNode field : binaryFields(document)) {
                    decode(file, field).ifPresent(values::add);
                }
            }
        } catch (YAMLException | IllegalArgumentException malformed) {
            // Keep earlier documents. The parser's diagnostics can include secret values.
        }
        return values;
    }

    /** A kubeconfig often has no extension. Use content hints to skip unrelated files. */
    private static boolean looksLikeKubernetesData(@Nonnull String text) {
        return (text.contains("Secret") && text.contains("data"))
                || text.contains("binaryData")
                || text.contains(CA_DATA)
                || text.contains(CLIENT_CERT_DATA)
                || text.contains(CLIENT_KEY_DATA);
    }

    @Nonnull
    private static Set<ScalarNode> binaryFields(@Nonnull Node document) {
        Node kind = field(document, "kind");
        String type = kind instanceof ScalarNode scalar ? scalar.getValue() : "";
        return switch (type) {
            case "Secret" -> dataValues(field(document, "data"));
            case "ConfigMap" -> dataValues(field(document, "binaryData"));
            case "Config", "" -> kubeconfigValues(document); // kubeconfig's kind is optional.
            default -> Set.of();
        };
    }

    /** Every entry in Secret.data and ConfigMap.binaryData is base64, regardless of its name. */
    @Nonnull
    private static Set<ScalarNode> dataValues(@Nullable Node data) {
        Set<ScalarNode> values = new LinkedHashSet<>();
        for (NodeTuple entry : entries(data)) {
            addScalar(values, entry.getValueNode());
        }
        return values;
    }

    /** In a kubeconfig only the inline certificate and key fields contain binary material. */
    @Nonnull
    private static Set<ScalarNode> kubeconfigValues(@Nonnull Node document) {
        Set<ScalarNode> values = new LinkedHashSet<>();
        for (Node item : items(document, "clusters")) {
            Node cluster = field(item, "cluster");
            addScalar(values, field(cluster, CA_DATA));
        }
        for (Node item : items(document, "users")) {
            Node user = field(item, "user");
            addScalar(values, field(user, CLIENT_CERT_DATA));
            addScalar(values, field(user, CLIENT_KEY_DATA));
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

    /** Compose nodes with source marks without instantiating types named by YAML tags. */
    @Nonnull
    private static Iterable<Node> documents(@Nonnull String text, int byteLength) {
        var options = new LoaderOptions();
        options.setMaxAliasesForCollections(0);
        options.setCodePointLimit(byteLength);
        return new Yaml(options).composeAll(new StringReader(text));
    }

    @Nullable
    private static Node field(@Nullable Node node, @Nonnull String name) {
        for (NodeTuple entry : entries(node)) {
            if (entry.getKeyNode() instanceof ScalarNode key && name.equals(key.getValue())) {
                return entry.getValueNode();
            }
        }
        return null;
    }

    @Nonnull
    private static List<NodeTuple> entries(@Nullable Node node) {
        return node instanceof MappingNode mapping ? mapping.getValue() : List.of();
    }

    @Nonnull
    private static List<Node> items(@Nonnull Node document, @Nonnull String name) {
        Node node = field(document, name);
        return node instanceof SequenceNode sequence ? sequence.getValue() : List.of();
    }

    private static void addScalar(@Nonnull Set<ScalarNode> values, @Nullable Node node) {
        // SnakeYAML resolves aliases to the same node. Decode each physical scalar only once.
        if (node instanceof ScalarNode scalar) {
            values.add(scalar);
        }
    }
}
