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
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.Findings;
import org.pqca.scan.file.detect.material.DecodedMaterial.DecodedCertificate;

/**
 * Reports keys and certificates, then claims their source lines so later detectors skip them. A
 * binary match claims the whole file; an embedded match claims only its enclosing value.
 */
public final class MaterialDetector implements Detector {
    @Nullable private final CertificateInventory certificates;

    /** Reports all material immediately when inspecting a single file. */
    public MaterialDetector() {
        certificates = null;
    }

    /**
     * Collects certificates and trust settings across a tree for resolution in {@link #finish}.
     *
     * @param directoryRoot the local scan root, or {@code null} for an image filesystem
     */
    public MaterialDetector(
            @Nullable Path ccadb, @Nonnull List<String> trustStores, @Nullable Path directoryRoot) {
        certificates =
                new CertificateInventory(
                        ccadb, new TrustStoreLocations(trustStores, directoryRoot));
    }

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull Findings findings) {
        // A trust configuration file can appear before or after the certificates it selects.
        if (certificates != null) {
            certificates.readConfiguration(file);
        }
        var material = new MaterialFindings(findings, certificates);

        // A recognized binary object accounts for the entire file.
        if (reportBinary(file, file.location(), material)) {
            findings.claimFile();
            return;
        }

        // Claim only the lines of blocks that decoded successfully.
        for (EncodedObject block : EncodedObjects.inText(file)) {
            if (decodeAndReport(block, block.location(), material)) {
                findings.claim(block.location().lineNumber(), block.lastLine());
            }
        }

        // Embedded values carry locations in the original Kubernetes document.
        for (KubernetesData.Value value : KubernetesData.in(file)) {
            detectEmbeddedValue(value, material);
        }
    }

    @Override
    @Nonnull
    public ScanMetadata finish(@Nonnull Consumer<List<INode>> findings) throws IOException {
        return certificates == null ? ScanMetadata.EMPTY : certificates.finish(findings);
    }

    /** Every block in a decoded value points back to the same base64 text in the manifest. */
    private static void detectEmbeddedValue(
            @Nonnull KubernetesData.Value value, @Nonnull MaterialFindings findings) {
        // Anchor a decoded binary object to the field that contained it.
        DetectionLocation source = value.location();
        if (reportBinary(value.content(), source, findings)) {
            findings.local().claim(source.lineNumber(), value.lastLine());
            return;
        }

        // Text blocks inside the decoded value share the field's source range.
        for (EncodedObject block : EncodedObjects.inText(value.content())) {
            if (decodeAndReport(block, source, findings)) {
                findings.local().claim(source.lineNumber(), value.lastLine());
            }
        }
    }

    private static boolean reportBinary(
            @Nonnull FileContent content,
            @Nonnull DetectionLocation location,
            @Nonnull MaterialFindings findings) {
        // Check stores first: JKS and JCEKS resemble OpenPGP packets, and PKCS#12 resembles DER.
        if (content.text().isEmpty() && KeyStores.detect(content.bytes(), location, findings)) {
            return true;
        }

        Optional<EncodedObject> binary = EncodedObjects.wholeFile(content);
        return binary.isPresent() && decodeAndReport(binary.get(), location, findings);
    }

    private static boolean decodeAndReport(
            @Nonnull EncodedObject object,
            @Nonnull DetectionLocation location,
            @Nonnull MaterialFindings findings) {
        // Report an object only once it decodes and maps completely.
        try {
            List<DecodedMaterial> materials = MaterialDecoder.decode(object);
            List<INode> nodes = new ArrayList<>(materials.size());
            for (DecodedMaterial material : materials) {
                nodes.add(MaterialMapper.map(material, location));
            }

            // Defer certificates for issuer matching and publish the other nodes directly.
            for (int i = 0; i < nodes.size(); i++) {
                if (materials.get(i) instanceof DecodedCertificate certificate) {
                    findings.addCertificate((Certificate) nodes.get(i), certificate.holder());
                } else {
                    findings.add(nodes.get(i));
                }
            }

            return !nodes.isEmpty();
        } catch (IOException | GeneralSecurityException | RuntimeException unreadable) {
            // Scanned files can contain truncated, unsupported or unrelated encodings.
            return false;
        }
    }
}
