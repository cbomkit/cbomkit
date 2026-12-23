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

import com.ibm.mapper.model.Key;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import org.pqca.scan.file.material.ObservedCertificate;

/**
 * Reports keys and certificates that occupy part of a line, such as members of a minified JSON
 * document. Only the reported characters are withheld from credential rules.
 */
public interface InlineMaterialContext {
    /**
     * @param location the line where the value starts and its column, used as evidence
     * @param start the offset of the value's first character in the text
     * @param end the offset after its last character
     * @param certificate the certificate holding this key, which the scan resolves before the key
     *     is published, or {@code null}
     */
    void addInlineKey(
            @Nonnull Key key,
            @Nonnull FindingLocation location,
            int start,
            int end,
            @Nullable ObservedCertificate certificate);

    /** Bounds as for {@link #addInlineKey}. */
    void addInlineCertificate(
            @Nonnull ObservedCertificate certificate,
            @Nonnull FindingLocation location,
            int start,
            int end);
}
