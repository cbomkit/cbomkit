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
package org.pqca.detect.keys;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PublicKey;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.files.ScanFile;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.security.auth.x500.X500Principal;

/** Keep one signed object per whole-certificate digest, plus every occurrence for the writer. */
public final class CertificateInventory {
    @Nonnull
    private static final List<String> TRUST_DIRECTORIES =
            List.of(
                    "etc/ssl/certs/",
                    "etc/pki/ca-trust/extracted/",
                    "etc/ca-certificates/",
                    "usr/share/ca-certificates/");

    @Nonnull private final Map<String, Observed> certificates = new LinkedHashMap<>();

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
                copy.getSignatureAlgorithm().ifPresent(
                        signature -> CertificateSignature.useSigningKey(signature, key));
            }
        }
    }

    public void add(
            @Nonnull Certificate node, @Nonnull X509CertificateHolder holder, @Nonnull ScanFile file) {
        // Store entries have their own trust designation, independent of the store's path.
        if (node.getDetectionContext().keywords().isEmpty() && isTrustBundle(file)) {
            node.addProperty("cbomkit:trustAnchor", "true");
        }
        String identity = node.getIdentity().orElseThrow();
        Observed observed =
                certificates.computeIfAbsent(identity, ignored -> new Observed(holder, new ArrayList<>()));
        observed.occurrences().add(node);
    }

    private static boolean isTrustBundle(@Nonnull ScanFile file) {
        // Paths are relative to the image or directory. A directory scan can also start inside
        // the host's trust directory, in which case only the physical path has the prefix.
        for (String directory : TRUST_DIRECTORIES) {
            if (file.path().startsWith(directory) || file.contents().startsWith("/" + directory)) {
                return true;
            }
        }
        return false;
    }

    public boolean isEmpty() {
        return certificates.isEmpty();
    }

    @Nonnull
    public List<INode> resolve(@Nonnull CcadbSnapshot snapshot) throws IOException {
        Map<X500Principal, List<Observed>> subjects = new HashMap<>();
        for (Observed entry : certificates.values()) {
            var subject = new X500Principal(entry.holder().getSubject().getEncoded());
            subjects.computeIfAbsent(subject, ignored -> new ArrayList<>()).add(entry);
            snapshot.markMembership(entry.first());
        }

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
    private static boolean linkIssuers(@Nonnull Observed child, @Nonnull List<Observed> candidates) {
        @Nullable String authority = child.first().getExtensions().authorityKeyIdentifier();
        boolean verified = false;
        for (Observed candidate : candidates) {
            @Nullable String subject = candidate.first().getExtensions().subjectKeyIdentifier();
            if (authority != null && subject != null && !authority.equals(subject)) {
                continue;
            }
            var key = candidate.holder().getSubjectPublicKeyInfo();
            if (!CertificateSignature.verifies(child.holder(), key)) {
                continue;
            }
            if (child != candidate) {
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
        Certificate node = child.first();
        for (var entry : snapshot.candidates(node.getExtensions().authorityKeyIdentifier())) {
            if (!issuer.equals(new X500Principal(entry.subject()))) {
                continue;
            }
            var info = SubjectPublicKeyInfo.getInstance(entry.spki());
            if (CertificateSignature.verifies(child.holder(), info)) {
                PublicKey key = MaterialMapper.publicKey(info, node.getDetectionContext());
                child.signedBy(key);
                entry.describeIssuer(node, key);
            }
        }
    }
}
