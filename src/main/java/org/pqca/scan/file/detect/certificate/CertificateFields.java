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
package org.pqca.scan.file.detect.certificate;

import com.ibm.mapper.model.CertificateExtensions;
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
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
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

/** Decode X.509 facts independently of the schema selected for output. */
final class CertificateFields {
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
        read(holder, Extension.extendedKeyUsage, value -> fields.extendedKeyUsage(purposes(value)));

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
                    fields.authorityKeyIdentifier(hex(identifier.getKeyIdentifier()));
                });

        return fields.build();
    }

    private static void read(
            @Nonnull X509CertificateHolder holder,
            @Nonnull ASN1ObjectIdentifier oid,
            @Nonnull Consumer<ASN1Encodable> decode) {
        @Nullable Extension extension = holder.getExtension(oid);
        if (extension == null) {
            return;
        }

        try {
            decode.accept(extension.getParsedValue());
        } catch (RuntimeException malformed) {
            // An unreadable extension must not hide a certificate or its other extensions.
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
