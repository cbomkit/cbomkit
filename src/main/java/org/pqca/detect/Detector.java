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
package org.pqca.detect;

import jakarta.annotation.Nonnull;

import org.pqca.files.FileContent;

import java.io.IOException;

/**
 * Turns the contents of one file into mapper nodes.
 *
 * <p>Detectors run in a fixed order over the same {@link Findings}. A detector claims the lines of
 * each finding it reports, and a later detector leaves claimed lines alone. That single rule keeps a
 * decoded key from being reported again as a credential, and a credential from being copied into a
 * configuration setting.
 */
public interface Detector {
    void detect(@Nonnull FileContent file, @Nonnull Findings findings) throws IOException;
}
