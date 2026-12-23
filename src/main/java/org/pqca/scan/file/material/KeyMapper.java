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

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.math.BigInteger;
import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.RSAPrivateKey;
import org.bouncycastle.asn1.pkcs.RSAPublicKey;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.DSAParameter;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.X509ObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

/** Maps key facts independently of the container that supplied them. */
public final class KeyMapper {
    private KeyMapper() {}

    /** The PKCS#8 encryption scheme only describes how the private key is protected. */
    @Nonnull
    public static PrivateKey encryptedPrivateKey(
            @Nonnull AlgorithmIdentifier scheme,
            @Nonnull String format,
            @Nonnull DetectionLocation location) {
        return new PrivateKey(
                location, format, null, Pkcs8ProtectionMapper.securedBy(scheme, location));
    }

    /** Preserve a protection label the container's mapper rejected, even if JCA knows the name. */
    @Nonnull
    public static Algorithm unmappedProtection(
            @Nonnull String name, @Nonnull DetectionLocation location) {
        Algorithm algorithm = new Algorithm(name, Unknown.class, location);
        algorithm.put(new Unknown(location));
        return algorithm;
    }

    /** A PKCS#10 request carries the subject's public key and must use version zero. */
    @Nonnull
    public static Optional<PublicKey> requestKey(
            @Nonnull CertificationRequest request, @Nonnull DetectionLocation location)
            throws IOException {
        var info = request.getCertificationRequestInfo();
        return info.getVersion().hasValue(0)
                ? Optional.of(
                        publicKey(info.getSubjectPublicKeyInfo(), location, "PKCS#10 request"))
                : Optional.empty();
    }

    /** A symmetric key can have a known size even when its algorithm is unspecified. */
    @Nonnull
    public static SecretKey secretKey(
            @Nonnull String format,
            int bits,
            @Nullable IAlgorithm algorithm,
            @Nonnull DetectionLocation location) {
        // TODO(sonar-cryptography) Use a direct constructor once SecretKey accepts a format
        // and an unknown algorithm. Until then, copy a Key built with the protected constructor.
        var secret = new SecretKey(new Key(location, format, algorithm, Key.class) {});
        secret.put(new KeyLength(bits, location));
        return secret;
    }

    /** The mapper writes the first keyword as the occurrence's additionalContext. */
    @Nonnull
    public static DetectionLocation withRole(
            @Nonnull DetectionLocation location, @Nonnull String role) {
        return new DetectionLocation(
                location.filePath(),
                location.lineNumber(),
                location.offSet(),
                List.of(role),
                location.library());
    }

    @Nonnull
    public static PublicKey publicKey(
            @Nonnull SubjectPublicKeyInfo info,
            @Nonnull DetectionLocation location,
            @Nullable String role)
            throws IOException {
        return publicKey(info, role == null ? location : withRole(location, role));
    }

    @Nonnull
    public static PublicKey publicKey(
            @Nonnull SubjectPublicKeyInfo info, @Nonnull DetectionLocation location)
            throws IOException {
        // Report every public key as its DER SubjectPublicKeyInfo, whatever its file encoding.
        AlgorithmIdentifier id = info.getAlgorithm();
        PublicKey key =
                new PublicKey(
                        location,
                        "DER",
                        Asn1AlgorithmMapper.keyAlgorithm(id, location).orElse(null),
                        info.getEncoded(ASN1Encoding.DER));

        return withKeyLength(key, id, () -> rsaModulus(info), location);
    }

    @Nonnull
    public static PrivateKey privateKey(
            @Nonnull PrivateKeyInfo info,
            @Nonnull String format,
            @Nonnull DetectionLocation location) {
        AlgorithmIdentifier id = info.getPrivateKeyAlgorithm();
        PrivateKey key =
                new PrivateKey(
                        location,
                        format,
                        Asn1AlgorithmMapper.keyAlgorithm(id, location).orElse(null));

        return withKeyLength(
                key,
                id,
                () -> RSAPrivateKey.getInstance(info.parsePrivateKey()).getModulus(),
                location);
    }

    /** A private key whose public half is available from its container. */
    @Nonnull
    public static PrivateKey privateKey(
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
                        Asn1AlgorithmMapper.keyAlgorithm(id, location).orElse(null),
                        securedBy);

        return withKeyLength(privateKey, id, () -> rsaModulus(info), location);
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
