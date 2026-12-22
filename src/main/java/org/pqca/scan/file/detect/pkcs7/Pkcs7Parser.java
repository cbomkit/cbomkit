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
package org.pqca.scan.file.detect.pkcs7;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.cert.X509CertificateHolder;

/** Reads X.509 certificates from a CMS SignedData object. */
public final class Pkcs7Parser {
    private Pkcs7Parser() {}

    /**
     * The X.509 certificates of a CMS {@code SignedData}, as a PKCS#7 bundle such as a {@code .p7b}
     * stores a chain. A signature without certificates gives none. An entry that is not a readable
     * X.509 certificate, e.g. an attribute certificate, is skipped without dropping the others.
     */
    @Nonnull
    public static List<X509CertificateHolder> certificates(@Nonnull ContentInfo info) {
        // Only SignedData can supply the certificate set we need.
        if (!CMSObjectIdentifiers.signedData.equals(info.getContentType())) {
            return List.of();
        }
        @Nullable ASN1Set set = SignedData.getInstance(info.getContent()).getCertificates();
        if (set == null) {
            return List.of();
        }

        // Decode each certificate independently so one malformed entry cannot hide its siblings.
        List<X509CertificateHolder> certificates = new ArrayList<>();
        for (ASN1Encodable entry : set) {
            try {
                certificates.add(new X509CertificateHolder(Certificate.getInstance(entry)));
            } catch (RuntimeException unreadable) {
                // Report the rest of the set.
            }
        }

        return certificates;
    }
}
