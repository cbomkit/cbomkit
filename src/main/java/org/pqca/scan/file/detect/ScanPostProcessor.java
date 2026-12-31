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

/** Processes scan-wide findings before deferred results are published. */
@FunctionalInterface
public interface ScanPostProcessor {
    final class InputException extends IOException {
        public InputException(@Nonnull String message, @Nonnull Throwable cause) {
            super(message, cause);
        }
    }

    /** Called once after a successful walk, including an empty one, in registration order. */
    void process(@Nonnull ScanContext context) throws IOException;
}
