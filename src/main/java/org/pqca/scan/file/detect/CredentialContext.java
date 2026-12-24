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

/** Reports credential findings without passing the secret or surrounding text. */
@FunctionalInterface
public interface CredentialContext {
    /**
     * Reports one credential. Configuration settings that overlap any matched line are excluded.
     *
     * @param ruleId the matching rule's identifier, used as the credential name (e.g. {@code jwt})
     * @param location the whole file or the matched line ranges. The primary range comes first and
     *     supplies the reported start line. Include the captured value's byte range when known so
     *     separate credentials on the same line can be distinguished. Supporting ranges follow,
     *     even if they occur earlier in the file. A whole-file match starts on line 1.
     */
    void addCredential(@Nonnull String ruleId, @Nonnull FindingLocation location);
}
