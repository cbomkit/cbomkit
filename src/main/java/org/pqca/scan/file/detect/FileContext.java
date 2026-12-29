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

import com.ibm.mapper.model.Configuration.Setting;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.pqca.scan.file.detect.ArmoredBlockLocator.Block;
import org.pqca.scan.file.material.ConfigurationMapper;
import org.pqca.scan.file.material.ObservedCertificate;
import org.pqca.scan.file.material.ObservedCmsSignature;
import org.pqca.scan.file.material.ObservedOpenPgpKey;
import org.pqca.scan.file.material.ObservedOpenPgpSignature;

/**
 * Collects detector findings for one file or decoded value. After detection, {@link #evaluate()}
 * resolves overlaps and {@link ScanContext} keeps findings that need other files.
 */
public final class FileContext implements Detector.Findings {
    @Nonnull private final FileContent file;
    @Nonnull private final DetectorChain embeddedDetectors;
    @Nullable private List<Block> armoredBlocks;

    record TrustAnchor(@Nonnull String path, @Nonnull FindingLocation location) {}

    /** A key the scan publishes after its certificate, so the link reaches the merged component. */
    record CertifiedKey(@Nonnull Key key, @Nonnull ObservedCertificate certificate) {}

    private record PendingCredential(
            @Nonnull String ruleId, @Nonnull FindingLocation.LineRanges location) {
        boolean isPrivateKey() {
            return ruleId.equals("private-key");
        }
    }

    private record PendingSetting(
            @Nonnull String format, @Nonnull Setting setting, @Nonnull FindingLocation location) {}

    @Nonnull private final List<Key> keys = new ArrayList<>();
    @Nonnull private final List<CertifiedKey> certifiedKeys = new ArrayList<>();

    // Signatures, certificate issuers and trust can depend on other files in the scan.
    @Nonnull private final List<ObservedCmsSignature> cmsSignatures = new ArrayList<>();
    @Nonnull private final List<ObservedOpenPgpKey> openPgpKeys = new ArrayList<>();
    @Nonnull private final List<ObservedOpenPgpSignature> openPgpSignatures = new ArrayList<>();
    @Nonnull private final List<DigestMaterial> jarManifestDigests = new ArrayList<>();
    @Nonnull private final List<SignatureMaterial> imageSignatures = new ArrayList<>();
    @Nonnull private final List<ObservedCertificate> certificates = new ArrayList<>();
    @Nonnull private final List<TrustAnchor> trustAnchors = new ArrayList<>();

    // A later finding can suppress an earlier credential or setting.
    @Nonnull private final List<PendingCredential> pendingCredentials = new ArrayList<>();
    @Nonnull private final List<PendingSetting> pendingSettings = new ArrayList<>();

    // Material suppresses credentials starting on its lines. Both mark lines as sensitive.
    @Nonnull private final BitSet materialLines = new BitSet();
    @Nonnull private final BitSet credentialLines = new BitSet();
    private boolean wholeFileCovered;

    // Material within a line suppresses only credentials captured inside its bytes, since text
    // beside it can be a credential. Its lines still exclude settings, as other material does.
    @Nonnull private final BitSet materialBytes = new BitSet();
    @Nonnull private final BitSet partialMaterialLines = new BitSet();

    /** Collect findings for this input without scanning further embedded values. */
    public FileContext(@Nonnull FileContent file) {
        this(file, DetectorChain.EMPTY);
    }

    public FileContext(@Nonnull FileContent file, @Nonnull DetectorChain embeddedDetectors) {
        this.file = file;
        this.embeddedDetectors = embeddedDetectors;
    }

    @Nonnull
    public FileContent file() {
        return file;
    }

    /** Locate blocks on first use so PEM, OpenPGP and OpenSSH share the same source ranges. */
    @Override
    @Nonnull
    public List<Block> armoredBlocks() {
        if (armoredBlocks == null) {
            armoredBlocks = ArmoredBlockLocator.inText(file);
        }
        return armoredBlocks;
    }

    @Override
    public void addKey(@Nonnull Key key, @Nonnull FindingLocation location) {
        keys.add(key);
        coverMaterial(location);
    }

    @Override
    public void addCertifiedKey(
            @Nonnull Key key,
            @Nonnull ObservedCertificate certificate,
            @Nonnull FindingLocation location) {
        // The scan publishes the key after the certificate so the link reaches its component.
        certifiedKeys.add(new CertifiedKey(key, certificate));
        coverMaterial(location);
    }

    @Override
    public void addCmsSignature(
            @Nonnull ObservedCmsSignature signature, @Nonnull FindingLocation location) {
        cmsSignatures.add(signature);
        coverMaterial(location);
    }

    @Override
    public void addJarManifestDigest(
            @Nonnull DigestMaterial digest, @Nonnull FindingLocation location) {
        jarManifestDigests.add(digest);
        coverMaterial(location);
    }

    /** A container image signature already names its signer, so nothing is left to resolve. */
    public void addImageSignature(@Nonnull SignatureMaterial signature) {
        imageSignatures.add(signature);
    }

    @Override
    public void addOpenPgpKey(@Nonnull ObservedOpenPgpKey key, @Nonnull FindingLocation location) {
        openPgpKeys.add(key);
        addKey(key.key(), location);
    }

    @Override
    public void addOpenPgpSignature(
            @Nonnull ObservedOpenPgpSignature signature, @Nonnull FindingLocation location) {
        openPgpSignatures.add(signature);
        coverMaterial(location);
    }

    @Override
    public void addCertificate(
            @Nonnull ObservedCertificate certificate, @Nonnull FindingLocation location) {
        certificates.add(certificate);
        coverMaterial(location);
    }

    @Override
    public void addKeyStore(
            @Nonnull List<PrivateKey> keys,
            @Nonnull List<ObservedCertificate> certificates,
            @Nonnull FindingLocation location) {
        // Keep entries the provider could read, even if a later entry failed.
        this.keys.addAll(keys);
        this.certificates.addAll(certificates);

        // A recognized store covers its input even when it exposes no entries.
        coverMaterial(location);
    }

    @Override
    public void addTrustAnchor(@Nonnull String path, @Nonnull FindingLocation location) {
        trustAnchors.add(new TrustAnchor(path, location));
    }

    @Override
    public void addCredential(@Nonnull String ruleId, @Nonnull FindingLocation location) {
        // Count physical lines the same way as the configuration parser.
        var lines =
                switch (location) {
                    case FindingLocation.WholeFile ignored -> {
                        int count = (int) file.text().orElseThrow().lines().count();
                        yield FindingLocation.lines(1, Math.max(1, count));
                    }
                    case FindingLocation.LineRanges ranges -> ranges;
                };

        // Even a suppressed credential can have a sensitive supporting part outside the key.
        pendingCredentials.add(new PendingCredential(ruleId, lines));
        lines.markLines(credentialLines);
    }

    @Override
    public void addSetting(
            @Nonnull String format, @Nonnull Setting setting, @Nonnull FindingLocation location) {
        pendingSettings.add(new PendingSetting(format, setting, location));
    }

    @Override
    public void detectEmbedded(@Nonnull byte[] decoded, @Nonnull FindingLocation location)
            throws IOException {
        // The child has no embedded detectors, so decoding stops after one layer.
        var embedded = new FileContext(file.embedded(decoded, location));
        embeddedDetectors.detect(embedded);

        // An empty store still identifies the whole value. A failed decode leaves it available.
        if (!embedded.wholeFileCovered
                && embedded.keys.isEmpty()
                && embedded.certifiedKeys.isEmpty()
                && embedded.cmsSignatures.isEmpty()
                && embedded.openPgpSignatures.isEmpty()
                && embedded.certificates.isEmpty()) {
            return;
        }

        // Every finding in the decoded value belongs to the same field in the parent file.
        keys.addAll(embedded.keys);
        certifiedKeys.addAll(embedded.certifiedKeys);
        cmsSignatures.addAll(embedded.cmsSignatures);
        openPgpKeys.addAll(embedded.openPgpKeys);
        openPgpSignatures.addAll(embedded.openPgpSignatures);
        certificates.addAll(embedded.certificates);
        coverMaterial(location);
    }

    private void coverMaterial(@Nonnull FindingLocation location) {
        // Embedded inputs only need the dispatch stop signal. Their parent tracks line coverage.
        if (location instanceof FindingLocation.WholeFile) {
            wholeFileCovered = true;
            return;
        }
        if (file.isEmbedded() || !(location instanceof FindingLocation.LineRanges lines)) {
            return;
        }

        // Material that shares its lines with other text claims only its own bytes. An empty
        // span, e.g. a public key, which is not a credential, claims nothing.
        @Nullable var bytes = lines.primaryBytes();
        if (bytes == null) {
            lines.markLines(materialLines);
        } else if (bytes.start() < bytes.end()) {
            lines.markPrimaryBytes(materialBytes);
            lines.markLines(partialMaterialLines);
        }
    }

    boolean wholeFileCovered() {
        return wholeFileCovered;
    }

    /** Whether the line must be excluded from configuration settings. */
    public boolean covered(int line) {
        return wholeFileCovered
                || materialLines.get(line)
                || partialMaterialLines.get(line)
                || credentialLines.get(line);
    }

    @Nonnull
    List<ObservedCmsSignature> cmsSignatures() {
        return cmsSignatures;
    }

    @Nonnull
    List<ObservedOpenPgpKey> openPgpKeys() {
        return openPgpKeys;
    }

    @Nonnull
    List<ObservedOpenPgpSignature> openPgpSignatures() {
        return openPgpSignatures;
    }

    @Nonnull
    List<SignatureMaterial> imageSignatures() {
        return imageSignatures;
    }

    @Nonnull
    List<DigestMaterial> jarManifestDigests() {
        return jarManifestDigests;
    }

    @Nonnull
    List<ObservedCertificate> certificates() {
        return certificates;
    }

    @Nonnull
    List<CertifiedKey> certifiedKeys() {
        return certifiedKeys;
    }

    @Nonnull
    List<TrustAnchor> trustAnchors() {
        return trustAnchors;
    }

    /** Evaluate overlaps once all detectors have contributed, regardless of their visit order. */
    @Nonnull
    public List<INode> evaluate() {
        var nodes = new ArrayList<INode>(keys);

        // A whole-file match leaves no text for credentials or configuration.
        if (!wholeFileCovered) {
            appendCredentials(nodes);
            appendSafeConfigurations(nodes);
        }
        return List.copyOf(nodes);
    }

    private void appendCredentials(@Nonnull List<INode> nodes) {
        if (pendingCredentials.isEmpty()) {
            return;
        }

        // Vendor patterns can match inside a private key even when the key failed to decode.
        var privateKeys =
                pendingCredentials.stream()
                        .filter(PendingCredential::isPrivateKey)
                        .map(PendingCredential::location)
                        .toList();

        // A match starting in a broken block can extend into a later, valid key. Material within a
        // line hides only values captured inside it.
        for (var pending : pendingCredentials) {
            var location = pending.location();
            int line = location.primary().first();
            if (materialLines.get(line) || location.primaryBytesWithin(materialBytes)) {
                continue;
            }

            // Only the captured value must fit inside the key. Supporting parts can be elsewhere.
            if (!pending.isPrivateKey()
                    && privateKeys.stream().anyMatch(key -> key.containsPrimaryBytes(location))) {
                continue;
            }
            nodes.add(new Credential(pending.ruleId(), file.path(), line));
        }
    }

    private void appendSafeConfigurations(@Nonnull List<INode> nodes) {
        if (pendingSettings.isEmpty()) {
            return;
        }

        // Check every contributing range, including the header that supplies the setting's scope.
        Map<String, List<Setting>> byFormat = new LinkedHashMap<>();
        for (var pending : pendingSettings) {
            var location = pending.location();
            if (location.overlaps(materialLines)
                    || location.overlaps(partialMaterialLines)
                    || location.overlaps(credentialLines)) {
                continue;
            }

            // Only the primary range supplies the line reported for a safe setting.
            var setting = pending.setting();
            var line = file.location(location).lineNumber();
            byFormat.computeIfAbsent(pending.format(), ignored -> new ArrayList<>())
                    .add(new Setting(setting.scope(), setting.key(), setting.value(), line));
        }

        // Map assets after filtering so a hidden setting cannot contribute a dependency.
        byFormat.forEach((format, settings) ->
                nodes.add(ConfigurationMapper.map(format, file.path(), settings)));
    }
}
