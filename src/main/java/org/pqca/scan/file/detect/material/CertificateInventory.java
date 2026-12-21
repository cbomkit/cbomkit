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
import com.ibm.mapper.model.PublicKey;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.file.detect.FileContent;

/**
 * Keep one signed object per certificate component, plus every occurrence for the writer. A
 * component is one whole certificate with one set of OpenSSL trust settings.
 */
final class CertificateInventory {
    @Nullable private final Path ccadb;
    @Nonnull private final TrustStoreLocations trustStores;
    @Nonnull private final Map<String, Observed> certificates = new LinkedHashMap<>();

    CertificateInventory(@Nullable Path ccadb, @Nonnull TrustStoreLocations trustStores) {
        this.ccadb = ccadb;
        this.trustStores = trustStores;
    }

    private record Observed(
            @Nonnull X509CertificateHolder holder, @Nonnull List<Certificate> occurrences) {
        // The writer merges issuer links and properties by identity, but maps each signature
        // separately. Enrich all copies before the first one goes to the writer.
        @Nonnull
        Certificate first() {
            return occurrences.getFirst();
        }

        void signedBy(@Nonnull PublicKey key) {
            for (Certificate copy : occurrences) {
                copy.getSignatureAlgorithm()
                        .ifPresent(signature -> CertificateSignature.useSigningKey(signature, key));
            }
        }
    }

    void readConfiguration(@Nonnull FileContent file) {
        trustStores.readConfiguration(file);
    }

    void add(@Nonnull Certificate node, @Nonnull X509CertificateHolder holder) {
        String identity = node.getIdentity().orElseThrow();
        Observed observed =
                certificates.computeIfAbsent(
                        identity, ignored -> new Observed(holder, new ArrayList<>()));
        observed.occurrences().add(node);
    }

    @Nonnull
    ScanMetadata finish(@Nonnull Consumer<List<INode>> findings) throws IOException {
        // Skip the bundled index when there are no certificates. Always validate an explicit file.
        if (certificates.isEmpty() && ccadb == null) {
            return ScanMetadata.EMPTY;
        }

        // Resolve issuers and trust only after all files have contributed to the inventory.
        CcadbSnapshot snapshot = CcadbSnapshot.load(ccadb);
        if (!certificates.isEmpty()) {
            findings.accept(resolve(snapshot));
        }

        // Report the snapshot date even when an explicit snapshot was only validated.
        return ScanMetadata.of(Map.of("cbomkit:ccadbDate", snapshot.date().toString()), List.of());
    }

    @Nonnull
    private List<INode> resolve(@Nonnull CcadbSnapshot snapshot) throws IOException {
        // Index all subjects and mark trust before resolving any issuer links.
        Map<X500Principal, List<Observed>> subjects = new HashMap<>();
        for (Observed entry : certificates.values()) {
            var subject = new X500Principal(entry.holder().getSubject().getEncoded());
            subjects.computeIfAbsent(subject, ignored -> new ArrayList<>()).add(entry);
            snapshot.markMembership(entry.first(), entry.holder());
            if (entry.occurrences().stream().anyMatch(trustStores::contains)) {
                entry.first().addProperty("cbomkit:trustAnchor", "true");
            }
        }

        // Consult the snapshot only when no issuer in the scan verifies the signature.
        List<INode> nodes = new ArrayList<>();
        for (Observed child : certificates.values()) {
            var issuer = new X500Principal(child.holder().getIssuer().getEncoded());
            if (!linkIssuers(child, subjects.getOrDefault(issuer, List.of()))) {
                resolveMissingIssuer(child, issuer, snapshot);
            }
            nodes.addAll(child.occurrences());
        }

        return nodes;
    }

    /** A self-signature supplies parameters but needs no graph edge. Keep every other match. */
    private static boolean linkIssuers(
            @Nonnull Observed child, @Nonnull List<Observed> candidates) {
        @Nullable String authority = child.first().getExtensions().authorityKeyIdentifier();
        boolean verified = false;

        // Several components can share an issuer. Link them in an order independent of the walk.
        List<Observed> ordered = new ArrayList<>(candidates);
        ordered.sort(
                Comparator.comparing(candidate -> candidate.first().getIdentity().orElseThrow()));

        // Discard candidates whose key identifiers contradict the child's authority identifier.
        for (Observed candidate : ordered) {
            @Nullable String subject = candidate.first().getExtensions().subjectKeyIdentifier();
            if (authority != null && subject != null && !authority.equals(subject)) {
                continue;
            }

            // Matching identifiers alone do not establish who signed the certificate.
            var key = candidate.holder().getSubjectPublicKeyInfo();
            if (!CertificateSignature.verifies(child.holder(), key)) {
                continue;
            }

            // Components of one certificate with different trust settings are not its issuers.
            if (!child.holder().equals(candidate.holder())) {
                child.first().addIssuer(candidate.first());
            }
            child.signedBy(candidate.first().getSubjectPublicKey().orElseThrow());
            verified = true;
        }

        return verified;
    }

    private static void resolveMissingIssuer(
            @Nonnull Observed child, @Nonnull X500Principal issuer, @Nonnull CcadbSnapshot snapshot)
            throws IOException {
        // Narrow the snapshot candidates by both authority key ID and issuer name.
        Certificate node = child.first();
        for (var entry : snapshot.candidates(node.getExtensions().authorityKeyIdentifier())) {
            if (!issuer.equals(new X500Principal(entry.subject()))) {
                continue;
            }

            // Describe a verified external issuer without adding its certificate to the scan.
            var info = SubjectPublicKeyInfo.getInstance(entry.spki());
            if (CertificateSignature.verifies(child.holder(), info)) {
                PublicKey key = MaterialMapper.publicKey(info, node.getDetectionContext());
                child.signedBy(key);
                entry.describeIssuer(node, key);
            }
        }
    }
}
