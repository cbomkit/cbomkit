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
package org.pqca.scan;

import jakarta.annotation.Nonnull;

/** User-facing messages for one scan. Standalone callers can opt in to either kind. */
public interface ScanFeedback {
    @Nonnull ScanFeedback NONE = new ScanFeedback() {};

    default void progress(@Nonnull String message) {}

    /** The scan can continue, but its results may be incomplete. */
    default void warning(@Nonnull String message) {}
}
