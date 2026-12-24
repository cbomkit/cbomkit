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

import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.material.DigestMaterial;
import jakarta.annotation.Nonnull;
import org.pqca.scan.file.material.ObservedCertificate;
import org.pqca.scan.file.material.ObservedCmsSignature;
import org.pqca.scan.file.material.ObservedOpenPgpKey;
import org.pqca.scan.file.material.ObservedOpenPgpSignature;

/** Reports keys, certificates, signatures and digests found in a file. */
public interface MaterialContext extends KeyContext, CertificateContext {
    /** A CMS signature may identify a signing certificate elsewhere in the scan. */
    void addCmsSignature(
            @Nonnull ObservedCmsSignature signature, @Nonnull FindingLocation location);

    /** A JAR signature file declares manifest digests for a separate CMS signature block. */
    void addJarManifestDigest(@Nonnull DigestMaterial digest, @Nonnull FindingLocation location);

    /** Keep the OpenPGP packet identifiers alongside the reported primary key or subkey. */
    void addOpenPgpKey(@Nonnull ObservedOpenPgpKey key, @Nonnull FindingLocation location);

    /** A document signature may identify a key in a separate OpenPGP key ring. */
    void addOpenPgpSignature(
            @Nonnull ObservedOpenPgpSignature signature, @Nonnull FindingLocation location);

    /**
     * Reports a key that depends on a certificate already added to this context, such as a JSON Web
     * Key and the first certificate of its {@code x5c} chain.
     */
    void addCertifiedKey(
            @Nonnull Key key,
            @Nonnull ObservedCertificate certificate,
            @Nonnull FindingLocation location);
}
