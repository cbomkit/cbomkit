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
package org.pqca.fixture;

import java.util.List;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.util.Arrays;

/**
 * Builds OpenSSL {@code TRUSTED CERTIFICATE} blocks: a certificate followed by {@code X509_AUX}, as
 * {@code openssl x509 -trustout} and p11-kit's {@code openssl-bundle} extractor write them.
 */
public final class TrustedCertificates {
    private TrustedCertificates() {}

    /**
     * @param trusted the explicitly trusted purposes, empty for an empty list, or {@code null}
     * @param rejected the explicitly rejected purposes, empty for an empty list, or {@code null}
     * @param alias the friendly name, or {@code null}
     */
    public static String pem(
            X509CertificateHolder certificate,
            List<String> trusted,
            List<String> rejected,
            String alias)
            throws Exception {
        // Preserve the difference between absent and explicitly empty purpose lists.
        ASN1EncodableVector fields = new ASN1EncodableVector();
        if (trusted != null) {
            fields.add(purposes(trusted));
        }
        if (rejected != null) {
            fields.add(new DERTaggedObject(false, 0, purposes(rejected)));
        }

        // The optional alias follows both purpose lists in X509_AUX.
        if (alias != null) {
            fields.add(new DERUTF8String(alias));
        }

        return pem(certificate, new DERSequence(fields));
    }

    /** A block with arbitrary trailing structure in its own encoding, e.g. BER or malformed. */
    public static String pem(X509CertificateHolder certificate, ASN1Encodable aux)
            throws Exception {
        byte[] trailer = aux.toASN1Primitive().getEncoded();
        byte[] body = Arrays.concatenate(certificate.getEncoded(), trailer);
        return Pkcs7Bundles.pem("TRUSTED CERTIFICATE", body);
    }

    private static DERSequence purposes(List<String> oids) {
        return new DERSequence(
                oids.stream().map(ASN1ObjectIdentifier::new).toArray(ASN1Encodable[]::new));
    }
}
