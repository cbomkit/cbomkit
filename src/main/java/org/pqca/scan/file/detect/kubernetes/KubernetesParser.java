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

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.IntUnaryOperator;
import org.pqca.scan.file.detect.EmbeddedContext;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;
import org.yaml.snakeyaml.nodes.ScalarNode;
import org.yaml.snakeyaml.nodes.Tag;

/** Decodes Kubernetes binary fields and retains their locations in the original YAML or JSON. */
final class KubernetesParser {
    private KubernetesParser() {}

    private record Value(@Nonnull byte[] decoded, @Nonnull FindingLocation location) {}

    static void parse(@Nonnull FileContent file, @Nonnull EmbeddedContext context)
            throws IOException {
        // Match parsed field values back to their original YAML locations.
        String text = file.text().orElseThrow();
        var offsets = byteOffsets(file);
        var sources = new SourceLocations(loaderOptions(file));
        List<Value> values = new ArrayList<>();
        try {
            for (Object document : new Yaml(sources).loadAll(text)) {
                var fields = KubernetesBinaryFields.valuesIn(document);
                for (ScalarNode field : sources.forDocument(fields)) {
                    decode(field, offsets).ifPresent(values::add);
                }
            }
        } catch (YAMLException | IllegalArgumentException malformed) {
            // Keep earlier documents. The parser's diagnostics can include secret values.
        }

        // Let failures from embedded detectors propagate outside the YAML error handler.
        for (var value : values) {
            context.detectEmbedded(value.decoded(), value.location());
        }
    }

    @Nonnull
    private static Optional<Value> decode(
            @Nonnull ScalarNode field, @Nonnull IntUnaryOperator offsets) {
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

        // Keep YAML's own line and column, including CR-only line breaks. A block can end
        // at the start of the next field, whose line must remain available to other detectors.
        var start = field.getStartMark();
        var end = field.getEndMark();
        int lastLine = end.getLine() + (end.getColumn() == 0 ? 0 : 1);

        // A sibling credential can share a line with this scalar, especially in compact JSON.
        var location =
                FindingLocation.lines(start.getLine() + 1, lastLine)
                        .atColumn(start.getColumn())
                        .withPrimaryBytes(
                                offsets.applyAsInt(start.getIndex()),
                                offsets.applyAsInt(end.getIndex()));
        return Optional.of(new Value(decoded, location));
    }

    @Nonnull
    private static IntUnaryOperator byteOffsets(@Nonnull FileContent file) {
        // SnakeYAML marks count code points. ASCII marks are already UTF-8 byte offsets.
        byte[] bytes = file.bytes();
        int length = file.text().orElseThrow().length();
        if (bytes.length == length) {
            return IntUnaryOperator.identity();
        }

        // FileContent already validated UTF-8. Each non-continuation byte begins a code point.
        int[] offsets = new int[length + 1];
        int point = 0;
        for (int i = 0; i < bytes.length; i++) {
            if ((bytes[i] & 0xC0) != 0x80) {
                offsets[point++] = i;
            }
        }
        offsets[point] = bytes.length;
        return index -> offsets[index];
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
