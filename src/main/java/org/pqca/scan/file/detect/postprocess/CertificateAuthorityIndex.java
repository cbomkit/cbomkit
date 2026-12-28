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

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.Sha256Fingerprint;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.zip.GZIPInputStream;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.CliLogger;
import org.pqca.scan.file.detect.FileAnalyzer;
import tools.jackson.databind.json.JsonMapper;

/**
 * Indexes an offline Common CA Database (CCADB) snapshot by certificate fingerprint and subject key
 * identifier. Disclosure alone implies no program membership.
 */
final class CertificateAuthorityIndex {
    @Nonnull private final LocalDate date;
    @Nonnull private final Map<String, Entry> byFingerprint = new HashMap<>();
    @Nonnull private final Map<String, List<Entry>> byKeyId = new HashMap<>();

    private record Report(@Nonnull LocalDate date, @Nonnull List<Entry> certificates) {}

    record Entry(
            @Nonnull String sha256,
            @Nullable String ski,
            @Nonnull byte[] subject,
            @Nonnull byte[] spki,
            @Nonnull List<String> roots,
            @Nonnull List<String> intermediates) {
        Entry {
            // Validate and normalize the identifiers used as lookup keys.
            sha256 = new Sha256Fingerprint(sha256).hex();
            if (ski != null) {
                HexFormat.of().parseHex(ski);
                ski = ski.toUpperCase(Locale.ROOT);
            }

            // Keep the certificate data and program memberships required for issuer lookups.
            Objects.requireNonNull(subject);
            Objects.requireNonNull(spki);
            roots = List.copyOf(roots);
            intermediates = List.copyOf(intermediates);
        }

        /** Keep reference data on the child; the issuer certificate was not found in the scan. */
        void describeIssuer(@Nonnull Certificate child, @Nonnull PublicKey key) {
            // Only a participating issuer contributes public program information.
            if (roots.isEmpty() && intermediates.isEmpty()) {
                return;
            }

            // Preserve each role alongside the combined list used by existing policies.
            child.addProperty("cbomkit:publicIssuerSha256", sha256);
            for (var program : roots) {
                child.addProperty("cbomkit:publicIssuerPrograms", program);
                child.addProperty("cbomkit:publicIssuerRootPrograms", program);
            }
            for (var program : intermediates) {
                child.addProperty("cbomkit:publicIssuerPrograms", program);
                child.addProperty("cbomkit:publicIssuerIntermediatePrograms", program);
            }

            // Include the issuer's key length when describing its algorithm.
            for (var node : key.getChildren().values()) {
                if (node instanceof Algorithm algorithm) {
                    key.hasChildOfType(KeyLength.class).ifPresent(algorithm::put);
                    child.addProperty("cbomkit:publicIssuerKeyAlgorithm", algorithm.asString());
                }
            }
        }
    }

    private CertificateAuthorityIndex(@Nonnull Report report) {
        // Reject an incomplete snapshot before building the indexes.
        date = Objects.requireNonNull(report.date());
        if (report.certificates().isEmpty()) {
            throw new IllegalArgumentException("Empty CCADB snapshot");
        }

        // Fingerprints are unique, but multiple certificates can share a key identifier.
        for (Entry entry : report.certificates()) {
            if (byFingerprint.put(entry.sha256(), entry) != null) {
                throw new IllegalArgumentException("Duplicate CCADB fingerprint");
            }
            if (entry.ski() != null) {
                byKeyId.computeIfAbsent(entry.ski(), ignored -> new ArrayList<>()).add(entry);
            }
        }
    }

    @Nonnull
    static CertificateAuthorityIndex load(@Nullable Path file) throws IOException {
        try (InputStream input =
                        file == null
                                ? CertificateAuthorityIndex.class.getResourceAsStream(
                                        "/ccadb.json.gz")
                                : Files.newInputStream(file);
                var gzip = new GZIPInputStream(Objects.requireNonNull(input))) {
            return new CertificateAuthorityIndex(JsonMapper.shared().readValue(gzip, Report.class));
        } catch (IOException | RuntimeException invalid) {
            throw new FileAnalyzer.InputException(
                    "Cannot read CCADB snapshot: "
                            + (file == null ? "ccadb.json.gz" : CliLogger.escape(file.toString())),
                    invalid);
        }
    }

    @Nonnull
    LocalDate date() {
        return date;
    }

    /** Match the whole certificate, whichever trust settings distinguish its component. */
    void markMembership(@Nonnull Certificate certificate, @Nonnull X509CertificateHolder holder)
            throws IOException {
        Entry entry = byFingerprint.get(Sha256Fingerprint.of(holder.getEncoded()).hex());
        if (entry != null) {
            entry.roots()
                    .forEach(program -> certificate.addProperty("cbomkit:rootPrograms", program));
            entry.intermediates()
                    .forEach(program ->
                            certificate.addProperty("cbomkit:intermediatePrograms", program));
        }
    }

    @Nonnull
    List<Entry> candidates(@Nullable String authorityKeyId) {
        return byKeyId.getOrDefault(authorityKeyId, List.of());
    }
}
