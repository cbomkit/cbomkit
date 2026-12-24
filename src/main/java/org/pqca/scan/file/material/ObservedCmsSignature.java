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
package org.pqca.scan.file.material;

import com.ibm.mapper.model.Sha256Fingerprint;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.math.BigInteger;
import java.util.HexFormat;
import java.util.Locale;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.cms.SignerInfo;

/**
 * One CMS signature and the signer identifier declared by its SignerInfo. No content, attributes or
 * signature bytes are retained.
 */
public record ObservedCmsSignature(
        @Nonnull SignatureMaterial signature, @Nonnull SignerIdentifier signerIdentifier) {
    private static final HexFormat HEX = HexFormat.of().withUpperCase();

    public sealed interface SignerIdentifier {}

    public record IssuerSerial(@Nonnull X500Principal issuer, @Nonnull BigInteger serial)
            implements SignerIdentifier {
        /** Match the CycloneDX 1.7 certificate's hexadecimal serial, without DER sign padding. */
        @Nonnull
        String serialHex() {
            String hex = serial.abs().toString(16).toUpperCase(Locale.ROOT);
            return (serial.signum() < 0 ? "-" : "") + (hex.length() % 2 == 0 ? hex : "0" + hex);
        }
    }

    public record SubjectKeyId(@Nonnull String hex) implements SignerIdentifier {}

    @Nonnull
    public static ObservedCmsSignature from(
            @Nonnull SignerInfo info, @Nonnull DetectionLocation source) throws IOException {
        // A certificate can sign more than once. Group only copies of the complete SignerInfo.
        if (info.getEncryptedDigest().getOctets().length == 0) {
            throw new IllegalArgumentException("Empty CMS signature");
        }
        SignerIdentifier identifier = signerIdentifier(info);
        String identity = Sha256Fingerprint.of(info.getEncoded(ASN1Encoding.DER)).hex();

        // The content digest is a separate field, even for schemes that also name a hash.
        var digestLocation = KeyMapper.withRole(source, "CMS content digest");
        var hash = Asn1AlgorithmMapper.digestAlgorithm(info.getDigestAlgorithm(), digestLocation);
        var digest =
                DigestMaterial.builder(digestLocation)
                        .identity(identity)
                        .format("CMS")
                        .algorithm(hash)
                        .build();

        // Attach the declared scheme and digest to the same signature occurrence.
        var location = KeyMapper.withRole(source, "CMS signature");
        var algorithm =
                Asn1AlgorithmMapper.cmsSignatureAlgorithm(
                        info.getDigestEncryptionAlgorithm(), info.getDigestAlgorithm(), location);
        var signature =
                SignatureMaterial.builder(location)
                        .identity(identity)
                        .format("CMS")
                        .algorithm(algorithm)
                        .build();
        signature.addDigest(digest);

        // Keep the signer claim independent of whether the certificate is in the scan.
        switch (identifier) {
            case IssuerSerial id -> {
                signature.addProperty("cbomkit:signerIssuer", CertificateMapper.name(id.issuer()));
                signature.addProperty("cbomkit:signerSerialNumber", id.serialHex());
            }
            case SubjectKeyId id ->
                    signature.addProperty("cbomkit:signerSubjectKeyIdentifier", id.hex());
        }
        return new ObservedCmsSignature(signature, identifier);
    }

    /** RFC 5652 section 5.3 ties the SignerInfo version to the choice of identifier. */
    @Nonnull
    private static SignerIdentifier signerIdentifier(@Nonnull SignerInfo info) throws IOException {
        var sid = info.getSID().toASN1Primitive();
        if (info.getVersion().hasValue(3)
                && sid instanceof ASN1TaggedObject tag
                && tag.hasContextTag(0)) {
            byte[] keyId = ASN1OctetString.getInstance(tag, false).getOctets();
            if (keyId.length > 0) {
                return new SubjectKeyId(HEX.formatHex(keyId));
            }
        } else if (info.getVersion().hasValue(1)
                && sid instanceof ASN1Sequence sequence
                && sequence.size() == 2) {
            var pair = IssuerAndSerialNumber.getInstance(sid);
            return new IssuerSerial(
                    new X500Principal(pair.getName().getEncoded()),
                    pair.getSerialNumber().getValue());
        }
        throw new IllegalArgumentException("Invalid CMS signer identifier");
    }

    /** The matched subject key supplies parameters, independently of the certificate's issuer. */
    public void link(@Nonnull ObservedCertificate certificate) {
        signature.addSigner(certificate.node());
        var key = certificate.node().getSubjectPublicKey().orElseThrow();
        CertificateSignatureMapper.useSigningKey(signature.getAlgorithm().orElseThrow(), key);
    }
}
