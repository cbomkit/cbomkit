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

import com.ibm.mapper.model.INode;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.List;
import java.util.function.Consumer;
import org.cyclonedx.model.LifecycleChoice.Phase;

/** A classpath service that provides one subcommand of {@code cbomkit scan}. */
public interface ScannerPlugin {
    /** Unique subcommand name, for example {@code image}. */
    @Nonnull
    String commandName();

    /** One-line description shown in command help. */
    @Nonnull
    String description();

    /**
     * Placeholder shown in CLI help for the target to scan. For example, the image scanner returns
     * {@code "IMAGE"} so the help shows {@code cbomkit scan image IMAGE}.
     */
    @Nonnull
    String targetPlaceholder();

    /** Lifecycle phase for both CLI and direct scans when the caller has not specified one. */
    @Nullable default Phase defaultPhase() {
        return null;
    }

    /**
     * Set defaults for the shared options and register this scanner's own options. The CLI calls
     * this once per command with fresh builders, before parsing any arguments.
     */
    default void configure(@Nonnull ScanOptions options) {}

    /**
     * Apply the request's exclusions and pass batches of nodes to {@code findings} during the scan.
     * Supply file locations relative to the scanned target, including any module directories.
     * Return the report properties, tools and any measured file coverage, or {@link
     * ScanMetadata#EMPTY} when there are none. The CLI checks coverage before publishing the CBOM.
     *
     * <p>Send progress and warnings through {@link org.pqca.CliLogger#LOG} and throw on failure so
     * the CLI reports it once. Keep credentials and scanned content out of messages.
     */
    @Nonnull
    ScanMetadata scan(@Nonnull ScanRequest request, @Nonnull Consumer<List<INode>> findings)
            throws Exception;
}
