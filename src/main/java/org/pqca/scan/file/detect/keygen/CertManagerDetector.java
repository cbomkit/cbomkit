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
package org.pqca.scan.file.detect.keygen;

import com.ibm.mapper.model.Configuration.Setting;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.StringReader;
import java.util.List;
import org.pqca.scan.file.detect.ConfigurationContext;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.LineRange;
import org.pqca.scan.file.material.ConfigurationMapper;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;
import org.yaml.snakeyaml.nodes.MappingNode;
import org.yaml.snakeyaml.nodes.Node;
import org.yaml.snakeyaml.nodes.ScalarNode;

/** Reports the private key that a cert-manager {@code Certificate} asks for. */
public final class CertManagerDetector implements Detector<ConfigurationContext> {
    @Override
    public void detect(@Nonnull FileContent file, @Nonnull ConfigurationContext context) {
        String text = file.text().orElse("");
        if (!text.contains("cert-manager.io/") || !text.contains("Certificate")) {
            return;
        }

        try {
            int document = 0;
            var yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
            for (Node root : yaml.composeAll(new StringReader(text))) {
                certificate(root, ++document, context);
            }
        } catch (YAMLException unreadable) {
            // Templates are often not YAML until rendered. Keep the documents already read.
        }
    }

    private static void certificate(
            @Nonnull Node root, int document, @Nonnull ConfigurationContext context) {
        if (!scalar(child(root, "kind")).equals("Certificate")
                || !scalar(child(root, "apiVersion")).startsWith("cert-manager.io/")) {
            return;
        }

        @Nullable Node metadata = child(root, "metadata");
        String name = scalar(child(metadata, "name"));
        String namespace = scalar(child(metadata, "namespace"));
        if (name.isBlank()) {
            name = "document " + document;
        } else if (!namespace.isBlank()) {
            name = namespace + "/" + name;
        }

        @Nullable Node spec = child(root, "spec");
        @Nullable Node privateKey = child(spec, "privateKey");
        List<String> scope = List.of("Certificate", name);
        add(scope, "spec.isCA", child(spec, "isCA"), context);
        add(scope, "spec.privateKey.algorithm", child(privateKey, "algorithm"), context);
        add(scope, "spec.privateKey.size", child(privateKey, "size"), context);
    }

    private static void add(
            @Nonnull List<String> scope,
            @Nonnull String key,
            @Nullable Node value,
            @Nonnull ConfigurationContext context) {
        if (scalar(value).isEmpty()) {
            return;
        }
        int line = value.getStartMark().getLine() + 1;
        context.addSetting(
                ConfigurationMapper.CERT_MANAGER_FORMAT,
                new Setting(scope, key, scalar(value)),
                FindingLocation.ranges(LineRange.of(line, line)));
    }

    @Nullable private static Node child(@Nullable Node node, @Nonnull String key) {
        if (node instanceof MappingNode mapping) {
            for (var entry : mapping.getValue()) {
                if (scalar(entry.getKeyNode()).equals(key)) {
                    return entry.getValueNode();
                }
            }
        }
        return null;
    }

    @Nonnull
    private static String scalar(@Nullable Node node) {
        return node instanceof ScalarNode value ? value.getValue() : "";
    }
}
