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

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.CertificateExtensions;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.Sha256Fingerprint;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;

/** Maps an X.509 certificate together with any trust settings supplied by its container. */
public final class CertificateMapper {
    // The JDK's RFC 2253 formatter otherwise prints these attributes as OIDs and hex values.
    @Nonnull
    private static final Map<String, String> DN_KEYWORDS =
            Map.of(
                    BCStyle.EmailAddress.getId(), "EMAILADDRESS",
                    BCStyle.SERIALNUMBER.getId(), "SERIALNUMBER",
                    BCStyle.NAME.getId(), "NAME");

    private CertificateMapper() {}

    @Nonnull
    public static Certificate certificate(
            @Nonnull X509CertificateHolder holder,
            @Nonnull String format,
            @Nonnull DetectionLocation location)
            throws IOException {
        return certificate(holder, format, location, null);
    }

    /** Local trust settings contribute to the certificate's component identity. */
    @Nonnull
    static Certificate certificate(
            @Nonnull X509CertificateHolder holder,
            @Nonnull String format,
            @Nonnull DetectionLocation location,
            @Nullable OpenSslTrustSettings trust)
            throws IOException {
        // CycloneDX fingerprints only the signed portion.
        PublicKey subject = KeyMapper.publicKey(holder.getSubjectPublicKeyInfo(), location);
        byte[] tbs = holder.toASN1Structure().getTBSCertificate().getEncoded(ASN1Encoding.DER);

        // The component identity also accounts for local trust settings.
        Certificate certificate =
                Certificate.builder(location)
                        .identity(CertificateIdentity.of(holder, trust))
                        .fingerprint(Sha256Fingerprint.of(tbs))
                        .subjectName(name(holder.getSubject()))
                        .issuerName(name(holder.getIssuer()))
                        .serialNumber(holder.getSerialNumber())
                        .notValidBefore(holder.getNotBefore().toInstant())
                        .notValidAfter(holder.getNotAfter().toInstant())
                        .certificateFormat(format)
                        .certificateFileExtension(CertificateFields.fileExtension(location))
                        .extensions(CertificateFields.extensions(holder))
                        .subjectPublicKey(subject)
                        .signatureAlgorithm(
                                SignatureAlgorithmMapper.certificateAlgorithm(holder, location))
                        .build();

        OpenSslTrustProperties.describe(certificate, holder, trust);
        return certificate;
    }

    @Nonnull
    private static String name(@Nonnull X500Name name) throws IOException {
        return name(new X500Principal(name.getEncoded()));
    }

    @Nonnull
    static String name(@Nonnull X500Principal principal) {
        return principal.getName(X500Principal.RFC2253, DN_KEYWORDS);
    }

    /** Decode X.509 facts independently of the schema selected for output. */
    private static final class CertificateFields {
        @Nonnull
        private static final Map<Integer, CertificateExtensions.KeyUsage> USAGES =
                Map.of(
                        KeyUsage.digitalSignature, CertificateExtensions.KeyUsage.DIGITAL_SIGNATURE,
                        KeyUsage.nonRepudiation, CertificateExtensions.KeyUsage.NON_REPUDIATION,
                        KeyUsage.keyEncipherment, CertificateExtensions.KeyUsage.KEY_ENCIPHERMENT,
                        KeyUsage.dataEncipherment, CertificateExtensions.KeyUsage.DATA_ENCIPHERMENT,
                        KeyUsage.keyAgreement, CertificateExtensions.KeyUsage.KEY_AGREEMENT,
                        KeyUsage.keyCertSign, CertificateExtensions.KeyUsage.KEY_CERT_SIGN,
                        KeyUsage.cRLSign, CertificateExtensions.KeyUsage.CRL_SIGN,
                        KeyUsage.encipherOnly, CertificateExtensions.KeyUsage.ENCIPHER_ONLY,
                        KeyUsage.decipherOnly, CertificateExtensions.KeyUsage.DECIPHER_ONLY);

        @Nonnull
        private static final Map<KeyPurposeId, String> PURPOSES =
                Map.of(
                        KeyPurposeId.anyExtendedKeyUsage, "anyExtendedKeyUsage",
                        KeyPurposeId.id_kp_serverAuth, "serverAuth",
                        KeyPurposeId.id_kp_clientAuth, "clientAuth",
                        KeyPurposeId.id_kp_codeSigning, "codeSigning",
                        KeyPurposeId.id_kp_emailProtection, "emailProtection",
                        KeyPurposeId.id_kp_timeStamping, "timeStamping",
                        KeyPurposeId.id_kp_OCSPSigning, "OCSPSigning");

        private CertificateFields() {}

        @Nullable static String fileExtension(@Nonnull DetectionLocation location) {
            // A store's suffix describes the container, not the certificates inside it.
            String path = location.filePath();
            int dot = path.lastIndexOf('.');
            if (dot < 0 || !location.keywords().isEmpty()) {
                return null;
            }

            // Preserve the spelling of recognized certificate suffixes.
            String suffix = path.substring(dot + 1);
            return switch (suffix.toLowerCase(Locale.ROOT)) {
                case "pem", "crt", "cer", "cert", "der" -> suffix;
                default -> null;
            };
        }

        @Nonnull
        static CertificateExtensions extensions(@Nonnull X509CertificateHolder holder) {
            // Read constraints and usages independently so one bad extension cannot hide another.
            var fields = CertificateExtensions.builder();
            read(
                    holder,
                    Extension.basicConstraints,
                    value -> fields.basicConstraints(constraints(value)));
            read(holder, Extension.keyUsage, value -> fields.keyUsage(usages(value)));
            read(
                    holder,
                    Extension.extendedKeyUsage,
                    value -> fields.extendedKeyUsage(purposes(value)));

            // Collect the subject's alternative names and the identifiers used for issuer matching.
            read(
                    holder,
                    Extension.subjectAlternativeName,
                    value -> fields.subjectAlternativeNames(names(value)));
            read(
                    holder,
                    Extension.subjectKeyIdentifier,
                    value -> {
                        var identifier = SubjectKeyIdentifier.getInstance(value);
                        fields.subjectKeyIdentifier(hex(identifier.getKeyIdentifier()));
                    });
            read(
                    holder,
                    Extension.authorityKeyIdentifier,
                    value -> {
                        var identifier = AuthorityKeyIdentifier.getInstance(value);
                        fields.authorityKeyIdentifier(hex(identifier.getKeyIdentifierOctets()));
                    });

            return fields.build();
        }

        private static void read(
                @Nonnull X509CertificateHolder holder,
                @Nonnull ASN1ObjectIdentifier oid,
                @Nonnull Consumer<ASN1Encodable> decode) {
            // Leave fields unset when the certificate omits the extension.
            @Nullable Extension extension = holder.getExtension(oid);
            if (extension == null) {
                return;
            }

            // Isolate malformed extensions so the rest of the certificate is still reported.
            try {
                decode.accept(extension.getParsedValue());
            } catch (RuntimeException malformed) {
                // Skip only this extension.
            }
        }

        @Nonnull
        private static CertificateExtensions.BasicConstraints constraints(
                @Nonnull ASN1Encodable value) {
            var constraint = BasicConstraints.getInstance(value);
            var length = constraint.getPathLenConstraint();
            return new CertificateExtensions.BasicConstraints(
                    constraint.isCA(), length == null ? null : length.intValueExact());
        }

        @Nonnull
        private static Set<CertificateExtensions.KeyUsage> usages(@Nonnull ASN1Encodable value) {
            // Translate the usage bit mask into the model's named usages.
            var usage = KeyUsage.getInstance(value);
            var result = EnumSet.noneOf(CertificateExtensions.KeyUsage.class);
            for (var entry : USAGES.entrySet()) {
                if (usage.hasUsages(entry.getKey())) {
                    result.add(entry.getValue());
                }
            }

            return result;
        }

        @Nonnull
        private static List<String> purposes(@Nonnull ASN1Encodable value) {
            return Arrays.stream(ExtendedKeyUsage.getInstance(value).getUsages())
                    .map(purpose -> PURPOSES.getOrDefault(purpose, purpose.getId()))
                    .toList();
        }

        @Nonnull
        private static List<String> names(@Nonnull ASN1Encodable value) {
            // Decode each alternative name independently in certificate order.
            List<String> names = new ArrayList<>();
            for (var entry : GeneralNames.getInstance(value).getNames()) {
                try {
                    names.add(alternativeName(entry));
                } catch (IOException malformed) {
                    // Preserve the other names even if one IP address has the wrong length.
                }
            }

            return names;
        }

        @Nonnull
        private static String alternativeName(@Nonnull GeneralName entry) throws IOException {
            var name = entry.getName();
            return switch (entry.getTagNo()) {
                case GeneralName.dNSName -> "DNS:" + name;
                case GeneralName.rfc822Name -> "email:" + name;
                case GeneralName.uniformResourceIdentifier -> "URI:" + name;
                case GeneralName.directoryName -> "DirName:" + name;
                case GeneralName.registeredID -> "RID:" + name;
                case GeneralName.iPAddress -> {
                    byte[] address = ASN1OctetString.getInstance(name).getOctets();
                    yield "IP:" + InetAddress.getByAddress(address).getHostAddress();
                }
                default -> "DER:" + hex(entry.getEncoded(ASN1Encoding.DER));
            };
        }

        @Nullable private static String hex(@Nullable byte[] bytes) {
            return bytes == null || bytes.length == 0 ? null : HexFormat.of().formatHex(bytes);
        }
    }

    /**
     * The identity that decides which copies of a certificate share a component. The report names a
     * certificate {@code certificate@id:<identity>} and merges components with the same identity.
     */
    private static final class CertificateIdentity {
        private CertificateIdentity() {}

        /**
         * The SHA-256 of the whole DER certificate. Copies with different OpenSSL trust settings
         * must stay apart, so a block with settings instead hashes {@code SEQUENCE { certificate,
         * [0] trusted OPTIONAL, [1] rejected OPTIONAL, [2] NULL OPTIONAL }}. Each list is sorted
         * and [2] marks unreadable settings. The alias and key identifier do not contribute.
         */
        @Nonnull
        static String of(
                @Nonnull X509CertificateHolder holder, @Nullable OpenSslTrustSettings trust)
                throws IOException {
            // Plain certificates use the fingerprint of the original encoding.
            if (trust == null) {
                return Sha256Fingerprint.of(holder.getEncoded()).hex();
            }

            // Tag each trust list separately so an absent list differs from an empty one.
            ASN1EncodableVector fields = new ASN1EncodableVector();
            fields.add(holder.toASN1Structure());
            if (trust.trusted() != null) {
                fields.add(purposes(0, trust.trusted()));
            }
            if (trust.rejected() != null) {
                fields.add(purposes(1, trust.rejected()));
            }

            // Distinguish unreadable settings from a certificate with no local restrictions.
            if (!trust.readable()) {
                fields.add(new DERTaggedObject(false, 2, DERNull.INSTANCE));
            }

            return Sha256Fingerprint.of(new DERSequence(fields).getEncoded(ASN1Encoding.DER)).hex();
        }

        @Nonnull
        private static DERTaggedObject purposes(
                int tag, @Nonnull List<ASN1ObjectIdentifier> purposes) {
            return new DERTaggedObject(
                    false, tag, new DERSequence(OpenSslTrustSettings.sorted(purposes)));
        }
    }

    /**
     * Component properties for the OpenSSL trust settings of a {@code TRUSTED CERTIFICATE} block.
     */
    private static final class OpenSslTrustProperties {
        @Nonnull private static final String CERTIFICATE_SHA256 = "cbomkit:certificateSha256";
        @Nonnull private static final String TRUSTED = "cbomkit:opensslTrustedPurposes";
        @Nonnull private static final String REJECTED = "cbomkit:opensslRejectedPurposes";
        @Nonnull private static final String STATUS = "cbomkit:opensslTrustSettings";

        private OpenSslTrustProperties() {}

        /**
         * Repeat a property for each purpose, in OID order. An explicitly empty list has the value
         * {@code none}. The certificate's own SHA-256 groups the components of one certificate.
         */
        static void describe(
                @Nonnull Certificate node,
                @Nonnull X509CertificateHolder holder,
                @Nullable OpenSslTrustSettings trust)
                throws IOException {
            // Plain certificates have no OpenSSL properties.
            if (trust == null) {
                return;
            }

            // Preserve the underlying certificate fingerprint even if the trust data is unreadable.
            node.addProperty(CERTIFICATE_SHA256, Sha256Fingerprint.of(holder.getEncoded()).hex());
            if (!trust.readable()) {
                node.addProperty(STATUS, "unreadable");
                return;
            }

            // Keep trusted and rejected purposes separate.
            addPurposes(node, TRUSTED, trust.trusted());
            addPurposes(node, REJECTED, trust.rejected());
        }

        private static void addPurposes(
                @Nonnull Certificate node,
                @Nonnull String name,
                @Nullable List<ASN1ObjectIdentifier> purposes) {
            // An explicitly empty list has a different meaning from an absent list.
            if (purposes == null) {
                return;
            }
            if (purposes.isEmpty()) {
                node.addProperty(name, "none");
            }

            // Use the same ordering and deduplication as the component identity.
            for (ASN1ObjectIdentifier purpose : OpenSslTrustSettings.sorted(purposes)) {
                node.addProperty(name, purpose.getId());
            }
        }
    }
}
