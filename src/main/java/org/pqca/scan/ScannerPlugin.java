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
import org.cyclonedx.model.Bom;

/** A classpath service that provides one subcommand of {@code cbomkit scan}. */
public interface ScannerPlugin {
    /** Unique subcommand name, for example {@code image}. */
    @Nonnull
    String commandName();

    /** One-line description shown in command help. */
    @Nonnull
    String description();

    /** Label for the required positional argument, for example {@code IMAGE}. */
    @Nonnull
    String targetLabel();

    /**
     * Set defaults for the shared options and register this scanner's own options. The CLI calls
     * this once per command with fresh builders, before parsing any arguments.
     */
    default void configure(@Nonnull ScanOptions options) {}

    /**
     * Apply the request's exclusions and lifecycle phase and return the report for the CLI to
     * publish. Send progress and warnings through {@link org.pqca.CliLogger#LOG} and throw on
     * failure so the CLI reports it once. Keep credentials and scanned content out of messages.
     */
    @Nonnull
    Bom scan(@Nonnull ScanRequest request) throws Exception;
}
