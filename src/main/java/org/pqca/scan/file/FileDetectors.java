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
package org.pqca.scan.file;

import com.ibm.mapper.model.INode;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.Detector.Findings;
import org.pqca.scan.file.detect.DetectorChain;
import org.pqca.scan.file.detect.FileAnalyzer;
import org.pqca.scan.file.detect.ReadPolicy;
import org.pqca.scan.file.detect.credentials.CredentialDetector;
import org.pqca.scan.file.detect.debian.DebianTrustDetector;
import org.pqca.scan.file.detect.der.DerDetector;
import org.pqca.scan.file.detect.jar.JarSignatureDetector;
import org.pqca.scan.file.detect.jwk.JsonWebKeyDetector;
import org.pqca.scan.file.detect.keystore.KeyStoreDetector;
import org.pqca.scan.file.detect.kubernetes.KubernetesDetector;
import org.pqca.scan.file.detect.openpgp.OpenPgpDetector;
import org.pqca.scan.file.detect.openssh.OpenSshDetector;
import org.pqca.scan.file.detect.openssl.OpenSslConfigDetector;
import org.pqca.scan.file.detect.pe.AuthenticodeDetector;
import org.pqca.scan.file.detect.pem.PemDetector;
import org.pqca.scan.file.detect.postprocess.CertificateIssuerResolver;
import org.pqca.scan.file.detect.postprocess.CmsSignerResolver;
import org.pqca.scan.file.detect.postprocess.JarSignatureResolver;
import org.pqca.scan.file.detect.postprocess.OpenPgpSignerResolver;
import org.pqca.scan.file.detect.postprocess.PublicCertificateAuthorityResolver;
import org.pqca.scan.file.detect.postprocess.TrustAnchorResolver;
import org.pqca.scan.file.detect.rpm.RpmSignatureDetector;
import org.pqca.scan.file.detect.wireguard.WireGuardDetector;

/** Configures the detectors and post-processors for one directory or image scan. */
public final class FileDetectors {
    private FileDetectors() {}

    @Nonnull
    public static FileAnalyzer forDirectory(
            @Nonnull FileScanOptions options,
            @Nonnull Path root,
            @Nonnull ScanCoverage coverage,
            @Nonnull Consumer<List<INode>> output) {
        return create(options, root, ReadPolicy.DIRECTORY, coverage, output);
    }

    @Nonnull
    public static FileAnalyzer forImage(
            @Nonnull FileScanOptions options,
            @Nonnull ScanCoverage coverage,
            @Nonnull Consumer<List<INode>> output) {
        return create(options, null, ReadPolicy.IMAGE, coverage, output);
    }

    /**
     * Create a standalone analyzer that propagates the first read failure.
     *
     * @param directoryRoot the local scan root, or {@code null} for an image filesystem
     */
    @Nonnull
    public static FileAnalyzer create(
            @Nonnull FileScanOptions options,
            @Nullable Path directoryRoot,
            @Nonnull Consumer<List<INode>> output) {
        return create(options, directoryRoot, ReadPolicy.FAIL_FAST, new ScanCoverage(), output);
    }

    @Nonnull
    private static FileAnalyzer create(
            @Nonnull FileScanOptions options,
            @Nullable Path directoryRoot,
            @Nonnull ReadPolicy readPolicy,
            @Nonnull ScanCoverage coverage,
            @Nonnull Consumer<List<INode>> output) {
        // Probe stores before binary key formats since their headers can overlap.
        List<Detector<? super Findings>> formats =
                List.of(
                        new KeyStoreDetector(),
                        new DerDetector(),
                        new AuthenticodeDetector(),
                        new RpmSignatureDetector(),
                        new OpenPgpDetector(),
                        new OpenSshDetector(),
                        new PemDetector(),
                        new JsonWebKeyDetector(),
                        new WireGuardDetector());

        // Decoded fields use only the material formats shared with the outer file.
        var embeddedDetectors = new DetectorChain(formats);

        // Only outer files supply JAR paths, Kubernetes fields, trust, credentials and
        // configuration.
        var detectors = new ArrayList<>(formats);
        detectors.add(new JarSignatureDetector());
        detectors.add(new KubernetesDetector());
        detectors.add(new DebianTrustDetector(directoryRoot));
        detectors.add(new CredentialDetector(options.confidence()));
        detectors.add(new OpenSslConfigDetector());

        // Verify local issuers before consulting the public CA snapshot for missing ones.
        return new FileAnalyzer(
                new DetectorChain(detectors),
                embeddedDetectors,
                List.of(
                        new CertificateIssuerResolver(),
                        new CmsSignerResolver(),
                        new JarSignatureResolver(),
                        new OpenPgpSignerResolver(),
                        new TrustAnchorResolver(options.trustStores(), directoryRoot),
                        new PublicCertificateAuthorityResolver(options.ccadb())),
                readPolicy,
                coverage,
                output);
    }
}
