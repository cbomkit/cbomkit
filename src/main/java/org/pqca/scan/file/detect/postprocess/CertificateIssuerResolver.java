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
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.security.auth.x500.X500Principal;
import org.pqca.scan.file.detect.ScanContext;
import org.pqca.scan.file.detect.ScanPostProcessor;
import org.pqca.scan.file.material.ObservedCertificate;

/** Verifies issuer relationships between certificates observed in the scanned filesystem. */
public final class CertificateIssuerResolver implements ScanPostProcessor {
    @Override
    public void process(@Nonnull ScanContext context) throws IOException {
        // Index all subjects before linking children, independently of traversal order.
        var certificates = context.certificates();
        Map<X500Principal, List<ObservedCertificate>> subjects = new HashMap<>();
        for (var certificate : certificates) {
            var subject = new X500Principal(certificate.holder().getSubject().getEncoded());
            subjects.computeIfAbsent(subject, ignored -> new ArrayList<>()).add(certificate);
        }

        // Resolve multiple matching issuers in a stable order.
        for (var candidates : subjects.values()) {
            candidates.sort(Comparator.comparing(ObservedCertificate::identity));
        }

        // Check every possible signing key for the child's issuer name.
        for (var child : certificates) {
            var issuer = new X500Principal(child.holder().getIssuer().getEncoded());
            for (var candidate : subjects.getOrDefault(issuer, List.of())) {
                linkIssuer(context, child, candidate);
            }
        }
    }

    private static void linkIssuer(
            @Nonnull ScanContext context,
            @Nonnull ObservedCertificate child,
            @Nonnull ObservedCertificate candidate) {
        // Discard candidates whose key identifiers contradict the child's authority identifier.
        @Nullable String authority = child.node().getExtensions().authorityKeyIdentifier();
        @Nullable String subject = candidate.node().getExtensions().subjectKeyIdentifier();
        if (authority != null && subject != null && !authority.equals(subject)) {
            return;
        }

        // Matching identifiers alone do not establish who signed the certificate.
        if (!child.verifiesWith(candidate.holder().getSubjectPublicKeyInfo())) {
            return;
        }

        // Different trust settings can give the same self-signed certificate several components.
        if (child.holder().equals(candidate.holder())) {
            child.node().addProperty("cbomkit:selfSigned", "true");
        } else {
            child.node().addIssuer(candidate.node());
        }
        context.recordSigningKey(child, candidate.node().getSubjectPublicKey().orElseThrow());
    }
}
