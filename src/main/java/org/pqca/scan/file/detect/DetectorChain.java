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

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.util.List;
import org.pqca.scan.file.detect.Detector.Findings;

/** Runs applicable detectors in order until a finding covers the entire input. */
public final class DetectorChain {
    @Nonnull static final DetectorChain EMPTY = new DetectorChain(List.of());

    @Nonnull private final List<Detector<? super Findings>> detectors;

    public DetectorChain(@Nonnull List<? extends Detector<? super Findings>> detectors) {
        this.detectors = List.copyOf(detectors);
    }

    public void detect(@Nonnull FileContext context) throws IOException {
        // All detectors inspect the same input and report through their own interfaces.
        FileContent file = context.file();
        for (var detector : detectors) {
            if (context.wholeFileCovered()) {
                break;
            }
            if (detector.supports(file)) {
                detector.detect(file, context);
            }
        }
    }
}
