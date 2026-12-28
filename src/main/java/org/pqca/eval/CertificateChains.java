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
package org.pqca.eval;

import jakarta.annotation.Nonnull;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Bounded issuer paths for one policy subject. Only the current path participates in cycle checks.
 */
final class CertificateChains {
    static final int MAX_DEPTH = 16;
    static final int MAX_CHAINS = 256;

    @Nonnull private final Map<String, ReportCertificate> certificates;
    @Nonnull private final List<Map<String, Object>> path = new ArrayList<>();
    @Nonnull private final List<Map<String, Object>> chains = new ArrayList<>();

    private CertificateChains(@Nonnull Map<String, ReportCertificate> certificates) {
        this.certificates = certificates;
    }

    @Nonnull
    static List<Map<String, Object>> of(
            @Nonnull ReportCertificate subject,
            @Nonnull Map<String, ReportCertificate> certificates) {
        // Include the subject in cycle detection but omit it from the policy's issuer list.
        var walk = new CertificateChains(certificates);
        walk.path.add(subject.fields());
        walk.visit(subject);
        return List.copyOf(walk.chains);
    }

    private void visit(@Nonnull ReportCertificate current) {
        // Complete paths at the depth limit still have a known end. Trust anchors can have parents.
        if (current.selfSigned()) {
            finish("root");
            return;
        }
        if (current.issuerRefs().isEmpty() && current.publicIssuer() == null) {
            finish(current.publicCa() ? "public" : "missing");
            return;
        }
        if (path.size() - 1 == MAX_DEPTH) {
            finish("truncated");
            return;
        }

        // A CCADB lookup recorded on the child supplies one final issuer without a component.
        if (current.publicIssuer() != null) {
            if (alreadyVisited(current.publicIssuer())) {
                finish("cycle");
                return;
            }
            path.add(current.publicIssuer());
            finish("public");
            path.removeLast();
            return;
        }

        // Visit each cross-sign independently, stopping as soon as another path would overflow.
        for (var ref : current.issuerRefs()) {
            if (chains.size() >= MAX_CHAINS) {
                if (chains.size() == MAX_CHAINS) {
                    chains.add(Map.of("issuers", List.of(), "end", "truncated"));
                }
                return;
            }

            // Keep incomplete branches visible alongside any complete siblings.
            var issuer = certificates.get(ref);
            if (issuer == null) {
                finish("missing");
            } else if (alreadyVisited(issuer.fields())) {
                finish("cycle");
            } else {
                path.add(issuer.fields());
                visit(issuer);
                path.removeLast();
            }
        }
    }

    private boolean alreadyVisited(@Nonnull Map<String, Object> issuer) {
        // Copies with different OpenSSL trust settings can share the same DER certificate.
        var ref = issuer.get("bom-ref");
        var hash = issuer.get("sha256");
        return path.stream()
                .anyMatch(previous ->
                        (ref != null && ref.equals(previous.get("bom-ref")))
                                || (hash != null && hash.equals(previous.get("sha256"))));
    }

    private void finish(@Nonnull String end) {
        chains.add(Map.of("issuers", List.copyOf(path.subList(1, path.size())), "end", end));
    }
}
