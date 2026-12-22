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

import com.ibm.mapper.mapper.openpgp.OpenPgpPublicKeyMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.Sha256Fingerprint;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.RSAPrivateKey;
import org.bouncycastle.asn1.pkcs.RSAPublicKey;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.DSAParameter;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.X509ObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.scan.file.detect.DetectionSource;
import org.pqca.scan.file.detect.KeyContext;
import org.pqca.scan.file.detect.MaterialContext;
import org.pqca.scan.file.detect.SourceRange;
import org.pqca.scan.file.detect.mapping.AlgorithmIdentifiers;
import org.pqca.scan.file.detect.material.DecodedMaterial.DecodedCertificate;
import org.pqca.scan.file.detect.material.DecodedMaterial.DecodedPrivateKey;
import org.pqca.scan.file.detect.material.DecodedMaterial.DecodedPublicKey;
import org.pqca.scan.file.detect.material.DecodedMaterial.EncryptedPrivateKey;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenPgpKey;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenSshPrivateKey;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenSslTrust;
import org.pqca.scan.file.detect.material.DecodedMaterial.Protection;

/** Maps decoded keys and certificates to the shared mapper's key and certificate nodes. */
final class MaterialMapper {
    @Nonnull private static final OpenPgpPublicKeyMapper OPENPGP = new OpenPgpPublicKeyMapper();

    // RFC 2253 would print these common attributes as encoded values.
    @Nonnull
    private static final Map<String, String> DN_KEYWORDS =
            Map.of(
                    "1.2.840.113549.1.9.1", "EMAILADDRESS",
                    "2.5.4.5", "SERIALNUMBER",
                    "2.5.4.41", "NAME",
                    "0.9.2342.19200300.100.1.25", "DC",
                    "0.9.2342.19200300.100.1.1", "UID");

    private MaterialMapper() {}

    private record MappedBlock(
            @Nonnull List<Key> keys, @Nonnull List<ObservedCertificate> certificates) {
        boolean reportKeys(@Nonnull KeyContext context, @Nonnull SourceRange range) {
            keys.forEach(key -> context.addKey(key, range));
            return !keys.isEmpty();
        }
    }

    /** A bundle or key ring can produce several findings at the same location. */
    static void collect(@Nonnull EncodedObject object, @Nonnull MaterialContext context) {
        // Resolve all nodes before reporting anything from this block.
        var block = mapBlock(object, context);
        var range = object.range();

        // Keep the signed objects for issuer verification after the walk.
        block.reportKeys(context, range);
        for (var certificate : block.certificates()) {
            context.addCertificate(certificate.node(), certificate.holder(), range);
        }
    }

    /** A failed key decode leaves the detector free to try another encoding. */
    static boolean collectKeys(@Nonnull EncodedObject object, @Nonnull KeyContext context) {
        return mapBlock(object, context).reportKeys(context, object.range());
    }

    @Nonnull
    private static MappedBlock mapBlock(
            @Nonnull EncodedObject object, @Nonnull DetectionSource context) {
        // Discard the whole block on failure so partial results never hide a credential.
        List<Key> keys = new ArrayList<>();
        List<ObservedCertificate> certificates = new ArrayList<>();
        try {
            var location = context.source(object.location());
            for (var material : MaterialDecoder.decode(object)) {
                var node = map(material, location);
                if (node instanceof Key key) {
                    keys.add(key);
                } else if (material instanceof DecodedCertificate certificate) {
                    certificates.add(
                            new ObservedCertificate(
                                    (Certificate) node, certificate.holder(), false));
                }
            }
        } catch (IOException | GeneralSecurityException | RuntimeException unreadable) {
            return new MappedBlock(List.of(), List.of());
        }

        return new MappedBlock(keys, certificates);
    }

    @Nonnull
    static INode map(@Nonnull DecodedMaterial material, @Nonnull DetectionLocation location)
            throws IOException {
        return switch (material) {
            case DecodedCertificate certificate ->
                    certificate(
                            certificate.holder(),
                            certificate.format(),
                            location,
                            certificate.trust());
            case DecodedPublicKey key -> publicKey(key.info(), withRole(location, key.role()));
            case DecodedPrivateKey key -> privateKey(key.info(), key.format(), location);
            // The envelope hides the key algorithm. Never infer it from the encryption scheme.
            case EncryptedPrivateKey key ->
                    new PrivateKey(
                            location,
                            key.format(),
                            key.keyType() == null
                                    ? null
                                    : AlgorithmIdentifiers.keyAlgorithm(key.keyType(), location)
                                            .orElse(null),
                            ProtectionMapper.securedBy(key.protection(), location));
            case OpenSshPrivateKey key -> openSshPrivateKey(key, location);
            case OpenPgpKey key -> openPgpKey(key, location);
        };
    }

    /** The mapper writes the first keyword as the occurrence's additionalContext. */
    @Nonnull
    private static DetectionLocation withRole(
            @Nonnull DetectionLocation location, @Nullable String role) {
        return role == null
                ? location
                : new DetectionLocation(
                        location.filePath(),
                        location.lineNumber(),
                        location.offSet(),
                        List.of(role),
                        location.library());
    }

    @Nonnull
    static Certificate certificate(
            @Nonnull X509CertificateHolder holder,
            @Nonnull String format,
            @Nonnull DetectionLocation location)
            throws IOException {
        return certificate(holder, format, location, null);
    }

    /** Trust settings distinguish this certificate's component, not its key or signature. */
    @Nonnull
    private static Certificate certificate(
            @Nonnull X509CertificateHolder holder,
            @Nonnull String format,
            @Nonnull DetectionLocation location,
            @Nullable OpenSslTrust trust)
            throws IOException {
        // CycloneDX fingerprints only the signed portion.
        PublicKey subject = publicKey(holder.getSubjectPublicKeyInfo(), location);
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
                        .signatureAlgorithm(CertificateSignature.algorithm(holder, location))
                        .build();

        OpenSslTrustSettings.describe(certificate, holder, trust);
        return certificate;
    }

    @Nonnull
    private static String name(@Nonnull X500Name name) throws IOException {
        return new X500Principal(name.getEncoded()).getName(X500Principal.RFC2253, DN_KEYWORDS);
    }

    @Nonnull
    static PublicKey publicKey(
            @Nonnull SubjectPublicKeyInfo info, @Nonnull DetectionLocation location)
            throws IOException {
        // Report every public key as its DER SubjectPublicKeyInfo, whatever its file encoding.
        AlgorithmIdentifier id = info.getAlgorithm();
        PublicKey key =
                new PublicKey(
                        location,
                        "DER",
                        AlgorithmIdentifiers.keyAlgorithm(id, location).orElse(null),
                        info.getEncoded(ASN1Encoding.DER));

        return withKeyLength(key, id, () -> rsaModulus(info), location);
    }

    @Nonnull
    private static PrivateKey privateKey(
            @Nonnull PrivateKeyInfo info,
            @Nonnull String format,
            @Nonnull DetectionLocation location) {
        AlgorithmIdentifier id = info.getPrivateKeyAlgorithm();
        PrivateKey key =
                new PrivateKey(
                        location,
                        format,
                        AlgorithmIdentifiers.keyAlgorithm(id, location).orElse(null));

        return withKeyLength(
                key,
                id,
                () -> RSAPrivateKey.getInstance(info.parsePrivateKey()).getModulus(),
                location);
    }

    @Nonnull
    private static Key openPgpKey(@Nonnull OpenPgpKey packet, @Nonnull DetectionLocation location)
            throws IOException {
        // Refine the public key algorithm with the usage encoded in the OpenPGP packet.
        @Nullable IAlgorithm algorithm =
                AlgorithmIdentifiers.keyAlgorithm(packet.info().getAlgorithm(), location)
                        .orElse(null);
        if (algorithm instanceof Algorithm decoded) {
            algorithm = OPENPGP.resolve(packet.algorithmTag(), decoded);
        }

        // Only secret packets can carry key protection metadata.
        Key key;
        if (packet.secret()) {
            key =
                    new PrivateKey(
                            location,
                            "OpenPGP",
                            algorithm,
                            securedBy(packet.protection(), location));
        } else {
            key =
                    new PublicKey(
                            location, "DER", algorithm, packet.info().getEncoded(ASN1Encoding.DER));
        }

        if (packet.bits() > 0) {
            key.put(new KeyLength(packet.bits(), location));
        }

        return key;
    }

    @Nonnull
    private static PrivateKey openSshPrivateKey(
            @Nonnull OpenSshPrivateKey key, @Nonnull DetectionLocation location) {
        // The container's cipher protects the key, whose algorithm its public half names.
        return privateKey(
                key.publicKey(), "OpenSSH", securedBy(key.protection(), location), location);
    }

    /** A private key whose public half is available from its container. */
    @Nonnull
    static PrivateKey privateKey(
            @Nullable SubjectPublicKeyInfo info,
            @Nonnull String format,
            @Nullable SecuredBy securedBy,
            @Nonnull DetectionLocation location) {
        // Preserve protection details even when the public half is unavailable.
        if (info == null) {
            return new PrivateKey(location, format, null, securedBy);
        }

        AlgorithmIdentifier id = info.getAlgorithm();
        PrivateKey privateKey =
                new PrivateKey(
                        location,
                        format,
                        AlgorithmIdentifiers.keyAlgorithm(id, location).orElse(null),
                        securedBy);

        return withKeyLength(privateKey, id, () -> rsaModulus(info), location);
    }

    @Nullable private static SecuredBy securedBy(
            @Nullable Protection protection, @Nonnull DetectionLocation location) {
        return protection == null ? null : ProtectionMapper.securedBy(protection, location);
    }

    @FunctionalInterface
    private interface Modulus {
        @Nonnull
        BigInteger read() throws IOException;
    }

    @Nonnull
    private static BigInteger rsaModulus(@Nonnull SubjectPublicKeyInfo info) throws IOException {
        return RSAPublicKey.getInstance(info.parsePublicKey()).getModulus();
    }

    @Nonnull
    private static <K extends Key> K withKeyLength(
            @Nonnull K key,
            @Nonnull AlgorithmIdentifier id,
            @Nonnull Modulus rsaModulus,
            @Nonnull DetectionLocation location) {
        // Read the modulus only for algorithms whose key length is derived from it.
        ASN1ObjectIdentifier oid = id.getAlgorithm();
        try {
            BigInteger modulus;
            if (PKCSObjectIdentifiers.rsaEncryption.equals(oid)
                    || PKCSObjectIdentifiers.id_RSASSA_PSS.equals(oid)
                    || X509ObjectIdentifiers.id_ea_rsa.equals(oid)) {
                modulus = rsaModulus.read();
            } else if (X9ObjectIdentifiers.id_dsa.equals(oid) && id.getParameters() != null) {
                // DSA carries p in the algorithm parameters, not in the public or private value.
                modulus = DSAParameter.getInstance(id.getParameters()).getP();
            } else {
                return key;
            }

            key.put(new KeyLength(modulus.bitLength(), location));
        } catch (IOException | RuntimeException unreadable) {
            // Report the key without a size.
        }

        return key;
    }
}
