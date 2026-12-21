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
import com.ibm.mapper.model.PublicKey;
import jakarta.annotation.Nonnull;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.bouncycastle.cert.X509CertificateHolder;

/** One certificate component, including all copies with the same OpenSSL trust settings. */
public final class ObservedCertificate {
    @Nonnull private final X509CertificateHolder holder;
    @Nonnull private final List<Certificate> occurrences = new ArrayList<>();
    private boolean trustedEntry;
    private boolean signingKeyKnown;

    public ObservedCertificate(@Nonnull X509CertificateHolder holder) {
        this.holder = holder;
    }

    public void add(@Nonnull Certificate node, boolean trustedEntry) {
        occurrences.add(node);
        this.trustedEntry |= trustedEntry;
    }

    @Nonnull
    public List<Certificate> occurrences() {
        return Collections.unmodifiableList(occurrences);
    }

    @Nonnull
    X509CertificateHolder holder() {
        return holder;
    }

    @Nonnull
    Certificate first() {
        return occurrences.getFirst();
    }

    boolean trustedEntry() {
        return trustedEntry;
    }

    boolean signingKeyKnown() {
        return signingKeyKnown;
    }

    void signedBy(@Nonnull PublicKey key) {
        // A verified self-signature supplies a key without creating an issuer edge.
        signingKeyKnown = true;

        // The writer merges issuer links by identity but maps each signature separately.
        for (Certificate copy : occurrences) {
            copy.getSignatureAlgorithm()
                    .ifPresent(signature -> CertificateSignature.useSigningKey(signature, key));
        }
    }
}
