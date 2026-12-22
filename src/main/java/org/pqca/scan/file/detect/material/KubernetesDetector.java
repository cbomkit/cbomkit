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
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.DetectorChain;
import org.pqca.scan.file.detect.EmbeddedContext;
import org.pqca.scan.file.detect.FileContent;

/** Inspects one layer of base64 values in Kubernetes manifests and kubeconfigs. */
public final class KubernetesDetector implements Detector<EmbeddedContext> {
    @Nonnull private final DetectorChain formats;

    public KubernetesDetector(@Nonnull DetectorChain formats) {
        this.formats = formats;
    }

    @Override
    public boolean supports(@Nonnull FileContent file) {
        // Kubeconfigs often have no extension. Check field names before loading YAML.
        String text = file.text().orElse("");
        return (text.contains("Secret") && text.contains("data"))
                || text.contains("binaryData")
                || (text.contains("-data")
                        && (text.contains("clusters") || text.contains("users")));
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull EmbeddedContext context)
            throws IOException {
        for (KubernetesData.Value value : KubernetesData.in(file)) {
            context.detectEmbedded(value.content(), value.location(), value.lastLine(), formats);
        }
    }
}
