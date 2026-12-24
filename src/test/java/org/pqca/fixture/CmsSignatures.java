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
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.DLSet;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/** Generate CMS signatures independently of which certificates the container includes. */
public final class CmsSignatures {
    public static final String CONTENT = "Synthetic document for CMS inventory tests";

    private CmsSignatures() {}

    public record Signer(
            KeyPair key, X509CertificateHolder certificate, String algorithm, boolean byKeyId) {
        public byte[] keyId() {
            return SubjectKeyIdentifier.fromExtensions(certificate.getExtensions())
                    .getKeyIdentifier();
        }
    }

    public static Signer signer(String name, String key, String algorithm, boolean byKeyId)
            throws Exception {
        // Use the same serial for different issuers to exercise both parts of the identifier.
        var pair = JsonWebKeys.pair(key);
        var subject = new X500Name("CN=" + name);
        var builder =
                new JcaX509v3CertificateBuilder(
                        subject,
                        BigInteger.valueOf(0xabc),
                        new Date(0),
                        new Date(86_400_000L),
                        subject,
                        pair.getPublic());
        builder.addExtension(
                Extension.subjectKeyIdentifier,
                false,
                new JcaX509ExtensionUtils().createSubjectKeyIdentifier(pair.getPublic()));

        // The certificate and document use independently chosen algorithms.
        String scheme = key.equals("RSA") ? "SHA256withRSA" : "SHA384withECDSA";
        var certificate =
                builder.build(new JcaContentSignerBuilder(scheme).build(pair.getPrivate()));
        return new Signer(pair, certificate, algorithm, byKeyId);
    }

    public static SignedData sign(
            boolean attached, List<X509CertificateHolder> certificates, Signer... signers)
            throws Exception {
        // Include only the selected certificates, in any order.
        var generator = new CMSSignedDataGenerator();
        for (var certificate : certificates) {
            generator.addCertificate(certificate);
        }

        // A signer can identify its certificate by issuer and serial or by subject key ID.
        var builder =
                new JcaSignerInfoGeneratorBuilder(new JcaDigestCalculatorProviderBuilder().build());
        for (var signer : signers) {
            var contentSigner =
                    new JcaContentSignerBuilder(signer.algorithm())
                            .build(signer.key().getPrivate());
            generator.addSignerInfoGenerator(
                    signer.byKeyId()
                            ? builder.build(contentSigner, signer.keyId())
                            : builder.build(contentSigner, signer.certificate()));
        }

        // Sign the same payload for detached and encapsulated cases.
        var content = new CMSProcessableByteArray(CONTENT.getBytes(StandardCharsets.UTF_8));
        return SignedData.getInstance(
                generator.generate(content, attached).toASN1Structure().getContent());
    }

    public static byte[] encode(SignedData signed, String encoding) throws Exception {
        return new ContentInfo(CMSObjectIdentifiers.signedData, signed).getEncoded(encoding);
    }

    /** Change just the declarations, preserving the original identifier and signature bytes. */
    public static SignerInfo withAlgorithms(
            SignerInfo original, AlgorithmIdentifier digest, AlgorithmIdentifier signature) {
        return new SignerInfo(
                original.getSID(),
                digest,
                original.getAuthenticatedAttributes(),
                signature,
                original.getEncryptedDigest(),
                original.getUnauthenticatedAttributes());
    }

    /** Preserve set order so a damaged entry can precede a readable one. */
    public static byte[] replaceSigners(SignedData original, ASN1Encodable... signers)
            throws Exception {
        var edited =
                new SignedData(
                        original.getVersion(),
                        original.getDigestAlgorithms(),
                        original.getEncapContentInfo(),
                        original.getCertificates(),
                        original.getCRLs(),
                        new DLSet(signers));
        return encode(edited, ASN1Encoding.DL);
    }
}
