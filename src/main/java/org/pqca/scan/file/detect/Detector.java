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
 * Inspects one input and reports any findings. The file context decides how findings overlap.
 *
 * @param <C> the context interface needed by this detector
 */
@FunctionalInterface
public interface Detector<C> {
    /** The chain can supply any of these interfaces. Coverage stays with FileContext. */
    interface Findings
            extends ArmoredMaterialContext,
                    KeyStoreContext,
                    CredentialContext,
                    ConfigurationContext,
                    TrustAnchorContext,
                    EmbeddedContext,
                    InlineMaterialContext {}

    /** Return without reporting findings when the input does not match this detector. */
    void detect(@Nonnull FileContent file, @Nonnull C context) throws IOException;
}
