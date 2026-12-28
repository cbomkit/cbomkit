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
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DLSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.CMSTypedData;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;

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
        // The certificate and document use independently chosen algorithms.
        var pair =
                key.equals("DSA")
                        ? KeyPairGenerator.getInstance("DSA").generateKeyPair()
                        : JsonWebKeys.pair(key);
        String scheme =
                switch (key) {
                    case "RSA" -> "SHA256withRSA";
                    case "DSA" -> "SHA256withDSA";
                    default -> "SHA384withECDSA";
                };
        var certificate =
                certificateBuilder(name, pair)
                        .build(new JcaContentSignerBuilder(scheme).build(pair.getPrivate()));
        return new Signer(pair, certificate, algorithm, byKeyId);
    }

    private static JcaX509v3CertificateBuilder certificateBuilder(String name, KeyPair pair)
            throws Exception {
        // Use the same serial for different issuers to exercise both parts of the identifier.
        var subject = new X500Name("CN=" + name);
        var builder =
                new JcaX509v3CertificateBuilder(
                        subject,
                        BigInteger.valueOf(0xabc),
                        new Date(0),
                        new Date(86_400_000L),
                        subject,
                        pair.getPublic());

        // The signer can refer to this certificate by its subject key identifier instead.
        builder.addExtension(
                Extension.subjectKeyIdentifier,
                false,
                new JcaX509ExtensionUtils().createSubjectKeyIdentifier(pair.getPublic()));
        return builder;
    }

    public static Signer timestampAuthority() throws Exception {
        // RFC 3161 requires a dedicated, critical time-stamping purpose.
        var pair = JsonWebKeys.pair("secp384r1");
        var builder = certificateBuilder("TSA", pair);
        builder.addExtension(
                Extension.extendedKeyUsage,
                true,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));

        // Use different hashes for the certificate and the token.
        var certificate =
                builder.build(
                        new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate()));
        return new Signer(pair, certificate, "SHA384withECDSA", false);
    }

    public static ContentInfo timestampToken(
            SignerInfo document, Signer authority, boolean includeCertificate) throws Exception {
        // The request imprints the document signature bytes, independently of its content hash.
        var request = new TimeStampRequestGenerator();
        request.setCertReq(includeCertificate);
        var imprint =
                MessageDigest.getInstance("SHA-256")
                        .digest(document.getEncryptedDigest().getOctets());

        // Have Bouncy Castle generate the signed TSTInfo and its signing-certificate attribute.
        var digests = new JcaDigestCalculatorProviderBuilder().build();
        var signer =
                new JcaContentSignerBuilder(authority.algorithm())
                        .build(authority.key().getPrivate());
        var generator =
                new TimeStampTokenGenerator(
                        new JcaSignerInfoGeneratorBuilder(digests)
                                .build(signer, authority.certificate()),
                        digests.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)),
                        new ASN1ObjectIdentifier("1.2.3.4.1"));
        generator.addCertificates(new JcaCertStore(List.of(authority.certificate())));
        return generator
                .generate(
                        request.generate(NISTObjectIdentifiers.id_sha256, imprint),
                        BigInteger.ONE,
                        new Date(1000))
                .toCMSSignedData()
                .toASN1Structure();
    }

    public static Attribute timestamps(ASN1Encodable... tokens) {
        return new Attribute(
                PKCSObjectIdentifiers.id_aa_signatureTimeStampToken, new DERSet(tokens));
    }

    public static SignerInfo withUnsignedAttributes(
            SignerInfo signer, ASN1Encodable... attributes) {
        return new SignerInfo(
                signer.getSID(),
                signer.getDigestAlgorithm(),
                signer.getAuthenticatedAttributes(),
                signer.getDigestEncryptionAlgorithm(),
                signer.getEncryptedDigest(),
                new DERSet(attributes));
    }

    public static SignedData sign(
            boolean attached, List<X509CertificateHolder> certificates, Signer... signers)
            throws Exception {
        var content = new CMSProcessableByteArray(CONTENT.getBytes(StandardCharsets.UTF_8));
        return sign(content, attached, certificates, signers);
    }

    static SignedData sign(
            CMSTypedData content,
            boolean attached,
            List<X509CertificateHolder> certificates,
            Signer... signers)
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

        // Sign the supplied payload, optionally including it in the envelope.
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
