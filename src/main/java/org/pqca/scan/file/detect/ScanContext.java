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

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import com.ibm.output.cyclondx.CBOMOptions;
import jakarta.annotation.Nonnull;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.file.ScanCoverage.Counts;
import org.pqca.scan.file.material.ObservedCertificate;
import org.pqca.scan.file.material.ObservedCmsSignature;
import org.pqca.scan.file.material.ObservedOpenPgpKey;
import org.pqca.scan.file.material.ObservedOpenPgpSignature;

/** State shared by post-processors for one scan. File contents stay in each file's context. */
public final class ScanContext {
    @Nonnull private final Consumer<List<INode>> output;

    @Nonnull
    private final Map<String, List<ObservedCertificate>> certificatesByIdentity =
            new LinkedHashMap<>();

    @Nonnull private final Set<String> certificatesWithSigningKey = new HashSet<>();
    @Nonnull private final Set<String> trustAnchors = new HashSet<>();

    // Keep signer claims and their candidate keys until the walk has finished.
    @Nonnull private final List<INode> certifiedKeys = new ArrayList<>();
    @Nonnull private final List<ObservedCmsSignature> cmsSignatures = new ArrayList<>();
    @Nonnull private final List<ObservedOpenPgpKey> openPgpKeys = new ArrayList<>();
    @Nonnull private final List<ObservedOpenPgpSignature> openPgpSignatures = new ArrayList<>();
    @Nonnull private final List<SignatureMaterial> imageSignatures = new ArrayList<>();

    @Nonnull
    private final Map<String, List<DigestMaterial>> jarManifestDigests = new LinkedHashMap<>();

    @Nonnull private final Map<String, String> properties = new LinkedHashMap<>();
    @Nonnull private final List<CBOMOptions.Tool> tools = new ArrayList<>();

    ScanContext(@Nonnull Consumer<List<INode>> output) {
        this.output = output;
    }

    void accept(@Nonnull FileContext file) {
        // Keep signer claims, certificate evidence and trust declarations for post-processing.
        cmsSignatures.addAll(file.cmsSignatures());
        openPgpKeys.addAll(file.openPgpKeys());
        openPgpSignatures.addAll(file.openPgpSignatures());
        imageSignatures.addAll(file.imageSignatures());
        if (!file.jarManifestDigests().isEmpty()) {
            jarManifestDigests.put(file.file().path(), List.copyOf(file.jarManifestDigests()));
        }
        file.trustAnchors().forEach(anchor -> trustAnchors.add(anchor.path()));
        file.certificates().forEach(this::addCertificate);

        // Link each certified key to the occurrence that publishing will merge.
        for (var certified : file.certifiedKeys()) {
            certified.key().put(certified.certificate().node());
            certifiedKeys.add(certified.key());
        }

        // Stream independent findings before the next file is read.
        List<INode> nodes = file.evaluate();
        if (!nodes.isEmpty()) {
            output.accept(nodes);
        }
    }

    private void addCertificate(@Nonnull ObservedCertificate certificate) {
        // The first occurrence supplies the signed object for this component.
        var copies =
                certificatesByIdentity.computeIfAbsent(
                        certificate.identity(), ignored -> new ArrayList<>(1));
        if (copies.isEmpty()) {
            copies.add(certificate);
            return;
        }

        // Reuse the signed object while keeping each copy's location and keystore trust.
        var holder = copies.getFirst().holder();
        copies.add(new ObservedCertificate(certificate.node(), holder, certificate.trustedEntry()));
    }

    @Nonnull
    public List<ObservedCmsSignature> cmsSignatures() {
        return Collections.unmodifiableList(cmsSignatures);
    }

    @Nonnull
    public List<ObservedOpenPgpKey> openPgpKeys() {
        return Collections.unmodifiableList(openPgpKeys);
    }

    @Nonnull
    public List<ObservedOpenPgpSignature> openPgpSignatures() {
        return Collections.unmodifiableList(openPgpSignatures);
    }

    /** Only digests linked to a CMS signer are published, through that signature. */
    @Nonnull
    public Map<String, List<DigestMaterial>> jarManifestDigests() {
        return Collections.unmodifiableMap(jarManifestDigests);
    }

    /** Resolve each component once, using its first occurrence. */
    @Nonnull
    public List<ObservedCertificate> certificates() {
        return certificatesByIdentity.values().stream().map(List::getFirst).toList();
    }

    /** All locations and keystore trust declarations for this component. */
    @Nonnull
    public List<ObservedCertificate> occurrencesOf(@Nonnull ObservedCertificate certificate) {
        return Collections.unmodifiableList(
                certificatesByIdentity.getOrDefault(certificate.identity(), List.of()));
    }

    public boolean signingKeyKnown(@Nonnull ObservedCertificate certificate) {
        return certificatesWithSigningKey.contains(certificate.identity());
    }

    public void recordSigningKey(@Nonnull ObservedCertificate certificate, @Nonnull PublicKey key) {
        // A verified self-signature supplies a signing key without creating an issuer link.
        certificatesWithSigningKey.add(certificate.identity());

        // Each occurrence has its own signature algorithm in the report.
        for (var copy : occurrencesOf(certificate)) {
            copy.useSigningKey(key);
        }
    }

    public boolean isTrustAnchor(@Nonnull String path) {
        return trustAnchors.contains(path);
    }

    public void addProperty(@Nonnull String name, @Nonnull String value) {
        properties.put(name, value);
    }

    public void addTool(@Nonnull CBOMOptions.Tool tool) {
        tools.add(tool);
    }

    @Nonnull
    ScanMetadata publish(@Nonnull Counts coverage) {
        // Publish all certificate occurrences once post-processing is complete.
        if (!certificatesByIdentity.isEmpty()) {
            var nodes = new ArrayList<INode>();
            for (var copies : certificatesByIdentity.values()) {
                copies.forEach(copy -> nodes.add(copy.node()));
            }
            output.accept(nodes);
        }

        // Certified keys follow every certificate they can depend on.
        if (!certifiedKeys.isEmpty()) {
            output.accept(List.copyOf(certifiedKeys));
        }

        // Publish each reference target explicitly. TSA signatures are in cmsSignatures too.
        if (!cmsSignatures.isEmpty()
                || !openPgpSignatures.isEmpty()
                || !imageSignatures.isEmpty()) {
            var nodes = new ArrayList<INode>();
            cmsSignatures.forEach(s -> addSignature(nodes, s.signature()));
            openPgpSignatures.forEach(s -> addSignature(nodes, s.signature()));
            imageSignatures.forEach(s -> addSignature(nodes, s));
            output.accept(nodes);
        }

        // Return the scan metadata even when there were no findings to publish.
        return new ScanMetadata(properties, tools, coverage);
    }

    private static void addSignature(
            @Nonnull List<INode> nodes, @Nonnull SignatureMaterial signature) {
        // The writer resolves references without traversing their targets.
        nodes.addAll(signature.getDigests());
        for (var timestamp : signature.getTimestamps()) {
            nodes.addAll(timestamp.getMessageImprints());
            nodes.add(timestamp);
        }
        nodes.add(signature);
    }
}
