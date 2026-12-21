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
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.pqca.scan.file.detect.FileContent;

/** Trust sources in one scanned filesystem. Only files that survive the scan filters contribute. */
public final class TrustStoreLocations {
    // Match generated bundles by name. Their siblings can be server certificates or extended
    // OpenSSL bundles (ca-bundle.trust.crt) containing both trusted and rejected certificates.
    @Nonnull
    private static final Set<String> BUNDLES =
            Set.of(
                    "/etc/ssl/certs/ca-certificates.crt",
                    "/etc/ssl/certs/ca-bundle.crt",
                    "/etc/ssl/cert.pem",
                    "/etc/ssl/ca-bundle.pem",
                    "/etc/pki/tls/certs/ca-bundle.crt",
                    "/etc/pki/tls/certs/ca-certificates.crt",
                    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
                    "/etc/pki/ca-trust/extracted/pem/email-ca-bundle.pem",
                    "/etc/pki/ca-trust/extracted/pem/objsign-ca-bundle.pem",
                    "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
                    "/etc/ca-certificates/extracted/email-ca-bundle.pem",
                    "/etc/ca-certificates/extracted/objsign-ca-bundle.pem");

    // p11-kit also has neutral and blocklist directories alongside the anchors.
    @Nonnull
    private static final List<String> ANCHORS =
            List.of(
                    "/etc/pki/ca-trust/source/anchors/",
                    "/usr/share/pki/ca-trust-source/anchors/",
                    "/etc/pki/ca-trust/extracted/pem/directory-hash/",
                    "/etc/pki/trust/anchors/",
                    "/usr/share/pki/trust/anchors/",
                    "/etc/ca-certificates/trust-source/anchors/",
                    "/usr/share/ca-certificates/trust-source/anchors/",
                    "/etc/ca-certificates/extracted/cadir/",
                    "/system/etc/security/cacerts/");

    @Nonnull private final List<String> custom;
    @Nullable private final Path directoryRoot;
    @Nonnull private final Set<String> debianCertificates = new HashSet<>();

    /** A directory scan can start inside a system trust directory. Images use only target paths. */
    public TrustStoreLocations(@Nonnull List<String> custom, @Nullable Path directoryRoot) {
        this.custom = List.copyOf(custom);
        this.directoryRoot = directoryRoot;
    }

    /** Debian's packaged certificates are opt-in. The configuration may follow them in the walk. */
    public void readConfiguration(@Nonnull FileContent file) {
        if (!file.path().equals("etc/ca-certificates.conf")) {
            return;
        }

        // Collect the enabled certificate paths relative to Debian's shared CA directory.
        for (String line : file.lines()) {
            String name = line.strip();
            if (name.endsWith(".crt")
                    && !name.startsWith("#")
                    && !name.startsWith("!")
                    && !name.startsWith("trust-source/")) {
                debianCertificates.add("usr/share/ca-certificates/" + name);
            }
        }
    }

    boolean contains(@Nonnull Certificate certificate) {
        // KeyStores handles trusted entries explicitly. Neither a private-key chain nor an
        // unclassified PKCS#12 bag inherits trust from the container's location.
        var source = certificate.getDetectionContext();
        if (!source.keywords().isEmpty()) {
            return false;
        }

        // Explicit stores can name either a single file or a directory tree.
        String path = source.filePath();
        for (String store : custom) {
            if (path.equals(store) || path.startsWith(store + "/")) {
                return true;
            }
        }

        // Apply the distribution's format and location rules to the remaining certificates.
        boolean pem = certificate.getCertificateFormat().filter("PEM"::equals).isPresent();
        if (pem && debianCertificates.contains(path)) {
            return true;
        }

        // Directory scans can start at the system store itself or above it.
        return systemStore("/" + path, pem)
                || (directoryRoot != null
                        && systemStore(directoryRoot.resolve(path).toString(), pem));
    }

    private static boolean systemStore(@Nonnull String path, boolean pem) {
        return BUNDLES.contains(path)
                || ANCHORS.stream().anyMatch(path::startsWith)
                || (pem
                        && path.startsWith("/usr/local/share/ca-certificates/")
                        && path.endsWith(".crt"));
    }
}
