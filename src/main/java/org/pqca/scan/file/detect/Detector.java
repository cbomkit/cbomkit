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

/**
 * Contributes discoveries to one file. The file context decides how findings overlap.
 *
 * @param <C> the reporting interface needed by this detector
 */
public interface Detector<C> {
    /** The chain can supply any of these reporting interfaces. Coverage stays with FileContext. */
    interface Findings
            extends MaterialContext,
                    KeyStoreContext,
                    CredentialContext,
                    ConfigurationContext,
                    TrustAnchorContext,
                    EmbeddedContext {}

    /** Check whether the input is a candidate before reporting any findings. */
    boolean supports(@Nonnull FileContent file);

    void detect(@Nonnull FileContent file, @Nonnull C context) throws IOException;
}
