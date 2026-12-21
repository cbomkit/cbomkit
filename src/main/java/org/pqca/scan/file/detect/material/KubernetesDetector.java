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

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.util.List;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileAnalyzer;
import org.pqca.scan.file.detect.FileContext;

/** Inspects one layer of base64 values in Kubernetes manifests and kubeconfigs. */
public final class KubernetesDetector implements Detector {
    @Nonnull private final List<Detector> formats;

    public KubernetesDetector(@Nonnull List<Detector> formats) {
        this.formats = List.copyOf(formats);
    }

    @Override
    public boolean supports(@Nonnull FileContext context) {
        // Kubeconfigs often have no extension. Check field names before loading YAML.
        String text = context.file().text().orElse("");
        return (text.contains("Secret") && text.contains("data"))
                || text.contains("binaryData")
                || (text.contains("-data")
                        && (text.contains("clusters") || text.contains("users")));
    }

    @Override
    public void detect(@Nonnull FileContext context) throws IOException {
        for (KubernetesData.Value value : KubernetesData.in(context.file())) {
            // Treat a decoded value as an independent input with the original field as evidence.
            var embedded = new FileContext(value.content(), value.location());
            FileAnalyzer.detect(formats, embedded);
            context.addEmbedded(embedded, value.location().lineNumber(), value.lastLine());
        }
    }
}
