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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.pkcs.ContentInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.pkcs.PKCS12PfxPdu;
import org.bouncycastle.pkcs.PKCS12SafeBag;
import org.bouncycastle.pkcs.PKCS12SafeBagFactory;

/** Inspects PKCS#12 contents that Java's KeyStore API silently skips. */
final class Pkcs12Contents {
    @Nonnull private final ContentInfo[] safes;

    Pkcs12Contents(@Nonnull byte[] bytes) throws IOException {
        safes = new PKCS12PfxPdu(bytes).getContentInfos();
    }

    record CertificateBag(@Nonnull X509CertificateHolder certificate, @Nullable String alias) {}

    boolean hasEncryptedData() {
        for (ContentInfo safe : safes) {
            if (PKCSObjectIdentifiers.encryptedData.equals(safe.getContentType())) {
                return true;
            }
        }

        return false;
    }

    /** OpenSSL's certificate-only exports lack Java's trusted-entry attribute. */
    @Nonnull
    List<CertificateBag> certificates() {
        // Only inspect bags available without a password.
        List<CertificateBag> certificates = new ArrayList<>();
        for (ContentInfo safe : safes) {
            if (!PKCSObjectIdentifiers.data.equals(safe.getContentType())) {
                continue;
            }

            // Retain each certificate's optional alias for its source location.
            for (var bag : new PKCS12SafeBagFactory(safe).getSafeBags()) {
                if (PKCSObjectIdentifiers.certBag.equals(bag.getType())
                        && bag.getBagValue() instanceof X509CertificateHolder holder) {
                    certificates.add(new CertificateBag(holder, friendlyName(bag)));
                }
            }
        }

        return certificates;
    }

    @Nullable private static String friendlyName(@Nonnull PKCS12SafeBag bag) {
        var attributes = bag.getAttributes();
        if (attributes == null) {
            return null;
        }

        // Accept only a string value from the friendly name attribute.
        for (var attribute : attributes) {
            if (PKCS12SafeBag.friendlyNameAttribute.equals(attribute.getAttrType())
                    && attribute.getAttrValues().size() > 0
                    && attribute.getAttrValues().getObjectAt(0) instanceof ASN1String name) {
                return name.getString();
            }
        }

        return null;
    }
}
