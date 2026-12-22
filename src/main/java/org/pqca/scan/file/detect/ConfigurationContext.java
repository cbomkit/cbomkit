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

import com.ibm.mapper.model.Configuration;
import jakarta.annotation.Nonnull;
import java.util.Optional;
import java.util.function.IntPredicate;

/** Defers reading settings in the given location until all sensitive lines are known. */
@FunctionalInterface
public interface ConfigurationContext {
    void addConfiguration(@Nonnull ConfigurationSource source, @Nonnull FindingLocation location);

    @FunctionalInterface
    interface ConfigurationSource {
        /** Exclude a setting if any of its lines are sensitive or outside the reported location. */
        @Nonnull
        Optional<Configuration> read(@Nonnull FileContent file, @Nonnull IntPredicate sensitive);
    }
}
