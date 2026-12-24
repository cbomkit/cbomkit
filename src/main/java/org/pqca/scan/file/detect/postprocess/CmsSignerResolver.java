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
package org.pqca.scan.file.detect.postprocess;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import javax.security.auth.x500.X500Principal;
import org.pqca.scan.file.detect.ScanContext;
import org.pqca.scan.file.detect.ScanPostProcessor;
import org.pqca.scan.file.material.ObservedCertificate;
import org.pqca.scan.file.material.ObservedCmsSignature.IssuerSerial;
import org.pqca.scan.file.material.ObservedCmsSignature.SignerIdentifier;
import org.pqca.scan.file.material.ObservedCmsSignature.SubjectKeyId;

/** Match CMS identifiers to scanned certificates without verifying signatures. */
public final class CmsSignerResolver implements ScanPostProcessor {
    @Override
    public void process(@Nonnull ScanContext context) throws IOException {
        if (context.cmsSignatures().isEmpty()) {
            return;
        }

        // Index each certificate component once. A second match makes the identifier ambiguous.
        Map<SignerIdentifier, Optional<ObservedCertificate>> index = new HashMap<>();
        for (var certificate : context.certificates()) {
            var holder = certificate.holder();
            var issuer = new X500Principal(holder.getIssuer().getEncoded());
            index.merge(
                    new IssuerSerial(issuer, holder.getSerialNumber()),
                    Optional.of(certificate),
                    (a, b) -> Optional.empty());

            // Only match an explicitly supplied subject key identifier.
            @Nullable String ski = certificate.node().getExtensions().subjectKeyIdentifier();
            if (ski != null) {
                index.merge(
                        new SubjectKeyId(ski),
                        Optional.of(certificate),
                        (a, b) -> Optional.empty());
            }
        }

        // A missing or ambiguous identifier cannot supply a signing key or its curve.
        for (var signature : context.cmsSignatures()) {
            index.getOrDefault(signature.signerIdentifier(), Optional.empty())
                    .ifPresent(signature::link);
        }
    }
}
