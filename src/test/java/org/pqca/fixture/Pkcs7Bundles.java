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

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.BERSequence;
import org.bouncycastle.asn1.BERSet;
import org.bouncycastle.asn1.BERTaggedObject;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Builds PKCS#7 certificate bundles, and the certificates in them, for the tests. */
public final class Pkcs7Bundles {
    private Pkcs7Bundles() {}

    /** A self-signed certificate with an EC P-256 key. */
    public static X509CertificateHolder certificate(String commonName) throws Exception {
        // Generate a fresh subject key for each certificate in the bundle.
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = generator.generateKeyPair();

        // Use the same name and key for the subject and issuer.
        X500Name name = new X500Name("CN=" + commonName);
        Date now = new Date();
        return new JcaX509v3CertificateBuilder(
                        name,
                        BigInteger.ONE,
                        now,
                        new Date(now.getTime() + 86_400_000L),
                        name,
                        pair.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate()));
    }

    /** A certificate-only SignedData, as openssl crl2pkcs7 writes it, in DER. */
    public static byte[] der(List<? extends ASN1Encodable> certificates) throws Exception {
        return contentInfo(new DERSet(certificates.toArray(ASN1Encodable[]::new)))
                .getEncoded(ASN1Encoding.DER);
    }

    /** The same bundle with indefinite lengths, as a streaming CMS encoder writes it. */
    public static byte[] ber(List<? extends ASN1Encodable> certificates) throws Exception {
        // Reuse the certificate set while varying the outer encoding.
        SignedData signed =
                SignedData.getInstance(
                        contentInfo(new BERSet(certificates.toArray(ASN1Encodable[]::new)))
                                .getContent());

        return new BERSequence(
                        new ASN1Encodable[] {
                            CMSObjectIdentifiers.signedData, new BERTaggedObject(0, signed)
                        })
                .getEncoded(ASN1Encoding.BER);
    }

    /** A PEM block with the given label around a DER bundle. */
    public static String pem(String label, byte[] der) {
        return "-----BEGIN "
                + label
                + "-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der)
                + "\n-----END "
                + label
                + "-----\n";
    }

    private static ContentInfo contentInfo(ASN1Set certificates) {
        // No digest algorithms, no content and no signers: the bundle only carries certificates.
        SignedData signed =
                new SignedData(
                        new DERSet(),
                        new ContentInfo(CMSObjectIdentifiers.data, null),
                        certificates,
                        null,
                        new DERSet());
        return new ContentInfo(CMSObjectIdentifiers.signedData, signed);
    }
}
