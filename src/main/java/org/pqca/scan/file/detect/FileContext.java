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
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.scan.file.detect.material.ObservedCertificate;

/**
 * Collects detector findings for one file or decoded value. After detection, {@link #evaluate()}
 * resolves overlaps and {@link ScanContext} keeps the certificates and trust declarations.
 */
public final class FileContext implements Detector.Findings {
    @Nonnull private final FileContent file;
    @Nullable private final DetectionLocation enclosingValue;

    // Keys and unreadable store reports, including those from decoded fields.
    @Nonnull private final List<INode> material = new ArrayList<>();

    // Certificate issuers and trust can depend on other files in the scan.
    @Nonnull private final List<ObservedCertificate> certificates = new ArrayList<>();
    @Nonnull private final List<String> trustAnchors = new ArrayList<>();

    // Record credential locations now and read configuration values after detection.
    @Nonnull private final List<Credential> credentials = new ArrayList<>();
    @Nonnull private final List<ConfigurationSource> pendingConfigurations = new ArrayList<>();

    // Material suppresses overlapping credentials. Both mark lines as sensitive.
    @Nonnull private final BitSet materialLines = new BitSet();
    @Nonnull private final BitSet credentialLines = new BitSet();
    private boolean wholeFileCovered;

    public FileContext(@Nonnull FileContent file) {
        this(file, null);
    }

    /** Decoded content has its own coverage, but its evidence points to the source value. */
    private FileContext(@Nonnull FileContent file, @Nullable DetectionLocation enclosingValue) {
        this.file = file;
        this.enclosingValue = enclosingValue;
    }

    @Nonnull
    public FileContent file() {
        return file;
    }

    @Override
    @Nonnull
    public DetectionLocation source(@Nonnull DetectionLocation location) {
        return enclosingValue == null ? location : enclosingValue;
    }

    @Override
    public void addKey(@Nonnull Key key, @Nonnull SourceRange range) {
        material.add(key);
        coverMaterial(range);
    }

    @Override
    public void addCertificate(
            @Nonnull Certificate node,
            @Nonnull X509CertificateHolder holder,
            @Nonnull SourceRange range) {
        certificates.add(new ObservedCertificate(node, holder, false));
        coverMaterial(range);
    }

    @Override
    public void addKeyStore(
            @Nonnull List<PrivateKey> keys,
            @Nonnull List<ObservedCertificate> entries,
            @Nullable Configuration status,
            @Nonnull SourceRange range) {
        // Keep entries the provider could read, even if a later entry failed.
        material.addAll(keys);
        certificates.addAll(entries);
        if (status != null) {
            material.add(status);
        }

        // A recognized store covers its input even when it exposes no entries.
        coverMaterial(range);
    }

    @Override
    public void addTrustAnchor(@Nonnull String path) {
        trustAnchors.add(path);
    }

    @Override
    public void addCredential(@Nonnull String rule, int line, @Nonnull List<Integer> partLines) {
        credentials.add(new Credential(rule, file.path(), line));
        credentialLines.set(line);
        partLines.forEach(credentialLines::set);
    }

    @Override
    public void addConfiguration(@Nonnull ConfigurationSource source) {
        pendingConfigurations.add(source);
    }

    @Override
    public void detectEmbedded(
            @Nonnull FileContent content,
            @Nonnull DetectionLocation location,
            int lastLine,
            @Nonnull DetectorChain formats)
            throws IOException {
        // A whole-file match inside a decoded value covers only the enclosing field.
        var embedded = new FileContext(content, location);
        formats.detect(embedded);
        if (!embedded.wholeFileCovered && embedded.materialLines.isEmpty()) {
            return;
        }

        // Merge successful findings, including certificates deferred until the scan finishes.
        material.addAll(embedded.material);
        certificates.addAll(embedded.certificates);
        coverMaterial(SourceRange.lines(location.lineNumber(), lastLine));
    }

    private void coverMaterial(@Nonnull SourceRange range) {
        switch (range) {
            case SourceRange.WholeFile ignored -> wholeFileCovered = true;
            case SourceRange.Lines(int first, int last) -> materialLines.set(first, last + 1);
        }
    }

    boolean wholeFileCovered() {
        return wholeFileCovered;
    }

    /** Whether the line must be excluded from configuration settings. */
    public boolean covered(int line) {
        return wholeFileCovered || materialLines.get(line) || credentialLines.get(line);
    }

    @Nonnull
    List<ObservedCertificate> certificates() {
        return certificates;
    }

    @Nonnull
    List<String> trustAnchors() {
        return trustAnchors;
    }

    /** Evaluate overlaps once all detectors have contributed, regardless of their visit order. */
    @Nonnull
    public List<INode> evaluate() {
        var nodes = new ArrayList<>(material);

        // A whole-file match leaves no text for credentials or configuration.
        if (!wholeFileCovered) {
            appendCredentialsOutsideMaterial(nodes);
            appendSafeConfigurations(nodes);
        }
        return List.copyOf(nodes);
    }

    private void appendCredentialsOutsideMaterial(@Nonnull List<INode> nodes) {
        // Multiple credentials can share a line, so only check material coverage here.
        for (Credential credential : credentials) {
            int line = credential.getDetectionContext().lineNumber();
            if (!materialLines.get(line)) {
                nodes.add(credential);
            }
        }
    }

    private void appendSafeConfigurations(@Nonnull List<INode> nodes) {
        for (ConfigurationSource source : pendingConfigurations) {
            source.read(file, this::covered).ifPresent(nodes::add);
        }
    }
}
