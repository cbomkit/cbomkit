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

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.function.IntPredicate;
import org.bouncycastle.cert.X509CertificateHolder;

/**
 * Collects detector findings for one file or decoded value. After detection, {@link #evaluate()}
 * resolves overlaps and {@link ScanContext} keeps the certificates and trust declarations.
 */
public final class FileContext {
    @Nonnull
    private static final Comparator<DetectionLocation> SOURCE_ORDER =
            Comparator.comparingInt(DetectionLocation::lineNumber)
                    .thenComparing(
                            DetectionLocation::offSet, Comparator.nullsFirst(Integer::compare));

    @Nonnull private final FileContent file;
    @Nullable private final DetectionLocation enclosingValue;

    // One block can yield several keys, such as the subject and CA keys of an SSH certificate.
    @Nonnull
    private final SortedMap<DetectionLocation, List<Key>> inlineKeys = new TreeMap<>(SOURCE_ORDER);

    // Binary keys, store entries and embedded values keep their discovery order.
    @Nonnull private final List<INode> otherMaterial = new ArrayList<>();

    // Certificate issuers and trust can depend on other files in the scan.
    @Nonnull private final List<CertificateOccurrence> certificates = new ArrayList<>();
    @Nonnull private final List<String> trustAnchors = new ArrayList<>();

    // Record credential locations now and read configuration values after detection.
    @Nonnull private final List<Credential> credentials = new ArrayList<>();
    @Nonnull private final List<ConfigurationSource> pendingConfigurations = new ArrayList<>();

    // Material suppresses overlapping credentials. Both mark lines as sensitive.
    @Nonnull private final BitSet materialLines = new BitSet();
    @Nonnull private final BitSet credentialLines = new BitSet();
    private boolean wholeFileClaimed;

    public FileContext(@Nonnull FileContent file) {
        this(file, null);
    }

    /** Decoded content has its own line claims, but all its evidence points to the source value. */
    public FileContext(@Nonnull FileContent file, @Nullable DetectionLocation enclosingValue) {
        this.file = file;
        this.enclosingValue = enclosingValue;
    }

    @Nonnull
    public FileContent file() {
        return file;
    }

    @Nonnull
    public DetectionLocation source(@Nonnull DetectionLocation location) {
        return enclosingValue == null ? location : enclosingValue;
    }

    public void addKey(@Nonnull Key key) {
        otherMaterial.add(key);
    }

    /** Sort by the local block position even when all keys point to the same enclosing field. */
    public void addKey(@Nonnull Key key, @Nonnull DetectionLocation start) {
        if (start.lineNumber() == null) {
            addKey(key);
        } else {
            inlineKeys.computeIfAbsent(start, ignored -> new ArrayList<>(1)).add(key);
        }
    }

    public void addUnreadableStore(@Nonnull Configuration status) {
        otherMaterial.add(status);
    }

    public void addCertificate(@Nonnull Certificate node, @Nonnull X509CertificateHolder holder) {
        certificates.add(new CertificateOccurrence(node, holder, false));
    }

    public void addTrustedEntry(@Nonnull Certificate node, @Nonnull X509CertificateHolder holder) {
        certificates.add(new CertificateOccurrence(node, holder, true));
    }

    public void addTrustAnchor(@Nonnull String path) {
        trustAnchors.add(path);
    }

    /** Retain only the rule and source coordinates, including optional parts for redaction. */
    public void addCredential(@Nonnull String rule, int line, @Nonnull List<Integer> partLines) {
        credentials.add(new Credential(rule, file.path(), line));
        credentialLines.set(line);
        partLines.forEach(credentialLines::set);
    }

    public void addConfiguration(@Nonnull ConfigurationSource source) {
        pendingConfigurations.add(source);
    }

    /** A decoded field can contain several keys or only deferred certificates. */
    public void addEmbedded(@Nonnull FileContext embedded, int firstLine, int lastLine) {
        // A failed decode leaves the original field available to other detectors.
        if (!embedded.hasClaims()) {
            return;
        }

        // Sort keys within the decoded field and claim its lines in the enclosing document.
        otherMaterial.addAll(embedded.orderedMaterial());
        certificates.addAll(embedded.certificates());
        claimMaterial(firstLine, lastLine);
    }

    public void claimMaterial(int firstLine, int lastLine) {
        materialLines.set(firstLine, lastLine + 1);
    }

    /** Marks the whole file as reported, e.g. when it is a single binary certificate. */
    public void claimFile() {
        wholeFileClaimed = true;
    }

    public boolean fileClaimed() {
        return wholeFileClaimed;
    }

    public boolean hasClaims() {
        return wholeFileClaimed || !materialLines.isEmpty() || !credentialLines.isEmpty();
    }

    /** Whether the line must be excluded from configuration settings. */
    public boolean claimed(int line) {
        return wholeFileClaimed || materialLines.get(line) || credentialLines.get(line);
    }

    @Nonnull
    List<CertificateOccurrence> certificates() {
        return certificates;
    }

    @Nonnull
    List<String> trustAnchors() {
        return trustAnchors;
    }

    /** Evaluate overlaps once all detectors have contributed, regardless of their visit order. */
    @Nonnull
    public List<INode> evaluate() {
        var nodes = orderedMaterial();

        // A whole-file match leaves no text for credentials or configuration.
        if (!wholeFileClaimed) {
            appendCredentialsOutsideMaterial(nodes);
            appendSafeConfigurations(nodes);
        }
        return List.copyOf(nodes);
    }

    @Nonnull
    private List<INode> orderedMaterial() {
        // Inline blocks come first, followed by store entries and decoded fields.
        var nodes = new ArrayList<INode>(inlineKeys.size() + otherMaterial.size());
        inlineKeys.values().forEach(nodes::addAll);
        nodes.addAll(otherMaterial);
        return nodes;
    }

    private void appendCredentialsOutsideMaterial(@Nonnull List<INode> nodes) {
        // Multiple credentials can share a line, so only check material claims here.
        for (Credential credential : credentials) {
            int line = credential.getDetectionContext().lineNumber();
            if (!materialLines.get(line)) {
                nodes.add(credential);
            }
        }
    }

    private void appendSafeConfigurations(@Nonnull List<INode> nodes) {
        for (ConfigurationSource source : pendingConfigurations) {
            source.read(file, this::claimed).ifPresent(nodes::add);
        }
    }

    record CertificateOccurrence(
            @Nonnull Certificate node,
            @Nonnull X509CertificateHolder holder,
            boolean trustedEntry) {}

    /** Read configuration values only after every detector has identified sensitive lines. */
    @FunctionalInterface
    public interface ConfigurationSource {
        @Nonnull
        Optional<Configuration> read(@Nonnull FileContent file, @Nonnull IntPredicate sensitive);
    }
}
