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
import java.util.function.IntPredicate;
import org.bouncycastle.cert.X509CertificateHolder;

/** Discoveries for one input. Only certificate occurrences and trust declarations outlive it. */
public final class FileContext {
    /** Read configuration values only after every detector has identified sensitive lines. */
    @FunctionalInterface
    public interface ConfigurationSource {
        @Nonnull
        Optional<Configuration> read(@Nonnull FileContent file, @Nonnull IntPredicate sensitive);
    }

    record CertificateOccurrence(
            @Nonnull Certificate node,
            @Nonnull X509CertificateHolder holder,
            boolean trustedEntry) {}

    private record Block(@Nonnull Key key, int line, int column) {}

    @Nonnull
    private static final Comparator<Block> SOURCE_ORDER =
            Comparator.comparingInt(Block::line).thenComparingInt(Block::column);

    @Nonnull private final FileContent file;
    @Nullable private final DetectionLocation enclosingValue;
    @Nonnull private final List<INode> material = new ArrayList<>();
    @Nonnull private final List<Block> blocks = new ArrayList<>();
    @Nonnull private final List<CertificateOccurrence> certificates = new ArrayList<>();
    @Nonnull private final List<String> trustAnchors = new ArrayList<>();
    @Nonnull private final List<Credential> credentials = new ArrayList<>();
    @Nonnull private final List<ConfigurationSource> configurations = new ArrayList<>();
    @Nonnull private final BitSet materialLines = new BitSet();
    @Nonnull private final BitSet credentialLines = new BitSet();
    private boolean wholeFile;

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
        material.add(key);
    }

    /** Interleaved formats must retain their original order, including blocks on the same line. */
    public void addKey(@Nonnull Key key, @Nonnull DetectionLocation start) {
        if (start.lineNumber() == null) {
            addKey(key);
        } else {
            blocks.add(new Block(key, start.lineNumber(), start.offSet()));
        }
    }

    public void addUnreadableStore(@Nonnull Configuration status) {
        material.add(status);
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

    @Nonnull
    List<CertificateOccurrence> certificates() {
        return certificates;
    }

    @Nonnull
    List<String> trustAnchors() {
        return trustAnchors;
    }

    /** Retain only the rule and source coordinates, including optional parts for redaction. */
    public void addCredential(@Nonnull String rule, int line, @Nonnull List<Integer> partLines) {
        credentials.add(new Credential(rule, file.path(), line));
        credentialLines.set(line);
        partLines.forEach(credentialLines::set);
    }

    public void addConfiguration(@Nonnull ConfigurationSource source) {
        configurations.add(source);
    }

    /** A decoded field can contain several keys or only deferred certificates. */
    public void addEmbedded(@Nonnull FileContext embedded, int firstLine, int lastLine) {
        // A failed decode leaves the original field available to other detectors.
        if (!embedded.hasClaims()) {
            return;
        }

        // Keep only the discoveries and the physical range in the enclosing document.
        material.addAll(embedded.orderedMaterial());
        certificates.addAll(embedded.certificates);
        claimMaterial(firstLine, lastLine);
    }

    public void claimMaterial(int first, int last) {
        materialLines.set(first, last + 1);
    }

    /** Marks the whole file as reported, e.g. when it is a single binary certificate. */
    public void claimFile() {
        wholeFile = true;
    }

    public boolean fileClaimed() {
        return wholeFile;
    }

    public boolean hasClaims() {
        return wholeFile || !materialLines.isEmpty() || !credentialLines.isEmpty();
    }

    public boolean claimed(int line) {
        return wholeFile || materialLines.get(line) || credentialLines.get(line);
    }

    /** Evaluate overlaps once all detectors have contributed, regardless of their visit order. */
    @Nonnull
    public List<INode> evaluate() {
        // A decoded key takes precedence over a credential; multiple credentials can share a line.
        var nodes = orderedMaterial();
        if (wholeFile) {
            return List.copyOf(nodes);
        }
        for (Credential credential : credentials) {
            if (!materialLines.get(credential.getDetectionContext().lineNumber())) {
                nodes.add(credential);
            }
        }

        // Only now is it safe to copy configuration values into the report.
        for (ConfigurationSource source : configurations) {
            source.read(file, this::claimed).ifPresent(nodes::add);
        }
        return List.copyOf(nodes);
    }

    @Nonnull
    private List<INode> orderedMaterial() {
        // Inline blocks precede store entries and decoded Kubernetes values.
        var nodes = new ArrayList<INode>(blocks.size() + material.size());
        blocks.sort(SOURCE_ORDER);
        blocks.forEach(block -> nodes.add(block.key()));
        nodes.addAll(material);
        return nodes;
    }
}
