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
package org.pqca.scan.file.detect;

import com.ibm.mapper.model.INode;
import com.ibm.output.cyclondx.CBOMOptions;
import jakarta.annotation.Nonnull;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.file.detect.material.ObservedCertificate;

/** State shared by resolvers for one scan. File contents stay with their individual visits. */
public final class ScanContext {
    @Nonnull private final Consumer<List<INode>> output;
    @Nonnull private final Map<String, ObservedCertificate> certificates = new LinkedHashMap<>();
    @Nonnull private final Set<String> trustAnchors = new HashSet<>();
    @Nonnull private final Map<String, String> properties = new LinkedHashMap<>();
    @Nonnull private final List<CBOMOptions.Tool> tools = new ArrayList<>();

    ScanContext(@Nonnull Consumer<List<INode>> output) {
        this.output = output;
    }

    void accept(@Nonnull FileContext file) {
        // Keep one signed object per component, with every occurrence for the report writer.
        trustAnchors.addAll(file.trustAnchors());
        for (var occurrence : file.certificates()) {
            String identity = occurrence.node().getIdentity().orElseThrow();
            certificates
                    .computeIfAbsent(
                            identity, ignored -> new ObservedCertificate(occurrence.holder()))
                    .add(occurrence.node(), occurrence.trustedEntry());
        }

        // Stream independent findings before the next file is read.
        List<INode> nodes = file.evaluate();
        if (!nodes.isEmpty()) {
            output.accept(nodes);
        }
    }

    @Nonnull
    public Collection<ObservedCertificate> certificates() {
        return Collections.unmodifiableCollection(certificates.values());
    }

    public boolean isTrustAnchor(@Nonnull String path) {
        return trustAnchors.contains(path);
    }

    /** Keep tools in resolver order and the latest value of each property. */
    public void addMetadata(@Nonnull ScanMetadata metadata) {
        properties.putAll(metadata.properties());
        tools.addAll(metadata.tools());
    }

    @Nonnull
    ScanMetadata publish() {
        // Every resolver has finished enriching the same certificate occurrences.
        if (!certificates.isEmpty()) {
            var nodes = new ArrayList<INode>();
            certificates.values().forEach(entry -> nodes.addAll(entry.occurrences()));
            output.accept(nodes);
        }

        // Capture the metadata even when an empty scan produced no findings.
        return ScanMetadata.of(properties, tools);
    }
}
