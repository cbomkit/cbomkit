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
package org.pqca.scan.file.detect.material;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.INode;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.scan.file.detect.Findings;

/** Routes certificates from decoded blocks and key stores to the same scan inventory. */
record MaterialFindings(@Nonnull Findings local, @Nullable CertificateInventory certificates) {
    void add(@Nonnull INode node) {
        local.add(node);
    }

    void addCertificate(@Nonnull Certificate node, @Nonnull X509CertificateHolder holder) {
        // Standalone detection has no later walk to resolve issuers, so preserve file order.
        if (certificates == null) {
            local.add(node);
        } else {
            certificates.add(node, holder);
        }
    }
}
