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

import com.ibm.mapper.mapper.asn1.Asn1DigestMapper;
import com.ibm.mapper.mapper.asn1.Asn1KeyMapper;
import com.ibm.mapper.mapper.asn1.Asn1SignatureMapper;
import com.ibm.mapper.mapper.jca.JcaAlgorithmMapper;
import com.ibm.mapper.mapper.jca.JcaMessageDigestMapper;
import com.ibm.mapper.mapper.jca.JcaSignatureMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.math.BigInteger;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ECParametersHolder;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;

/** Decodes ASN.1 parameters for the shared mappers and preserves the encoded algorithm OID. */
public final class Asn1AlgorithmMapper {
    @Nonnull private static final Asn1KeyMapper KEYS = new Asn1KeyMapper();
    @Nonnull private static final Asn1DigestMapper DIGESTS = new Asn1DigestMapper();
    @Nonnull private static final Asn1SignatureMapper SIGNATURES = new Asn1SignatureMapper();

    // Provider names keep identifiers readable when the ASN.1 mappers do not know them.
    @Nonnull
    private static final DefaultAlgorithmNameFinder NAMES = new DefaultAlgorithmNameFinder();

    @Nonnull private static final JcaAlgorithmMapper NAMED_KEYS = new JcaAlgorithmMapper();

    @Nonnull
    private static final JcaMessageDigestMapper NAMED_DIGESTS = new JcaMessageDigestMapper();

    @Nonnull private static final JcaSignatureMapper NAMED_SIGNATURES = new JcaSignatureMapper();

    private Asn1AlgorithmMapper() {}

    /** The algorithm of a key, including the curve or PSS hash its parameters identify. */
    @Nonnull
    public static Optional<IAlgorithm> keyAlgorithm(
            @Nonnull AlgorithmIdentifier id, @Nonnull DetectionLocation location) {
        // EC keys share one algorithm OID. Their parameters identify the curve.
        var oid = id.getAlgorithm();
        boolean ec = X9ObjectIdentifiers.id_ecPublicKey.equals(oid) || ECDH.OID.equals(oid.getId());
        @Nullable ASN1ObjectIdentifier curve = ec ? curveOid(id.getParameters()) : null;
        @Nullable RSASSAPSSparams pss = pssParameters(id);
        @Nullable String parameter =
                curve != null
                        ? curve.getId()
                        : pss != null ? pss.getHashAlgorithm().getAlgorithm().getId() : null;

        // A PSS key restricts the hash, but its salt length is only a minimum (RFC 4055 3.1).
        return KEYS.map(oid.getId(), parameter, location)
                .node()
                .map(key -> {
                    if (pss != null) {
                        putHash(key, pss, location);
                    }
                    return (IAlgorithm) key;
                })
                .or(() ->
                        NAMED_KEYS
                                .parse(NAMES.getAlgorithmName(id), location)
                                .filter(IAlgorithm.class::isInstance)
                                .map(IAlgorithm.class::cast))
                .map(key -> withOid(key, id, location));
    }

    /** A digest explicitly identified by its ASN.1 field, even for an unregistered OID. */
    @Nonnull
    public static Algorithm digestAlgorithm(
            @Nonnull AlgorithmIdentifier id, @Nonnull DetectionLocation location) {
        String name = NAMES.getAlgorithmName(id);
        Algorithm digest =
                DIGESTS.parse(id.getAlgorithm().getId(), location)
                        .or(() ->
                                NAMED_DIGESTS
                                        .parse(name, location)
                                        .filter(Algorithm.class::isInstance)
                                        .map(Algorithm.class::cast))
                        .orElseGet(() -> new Algorithm(name, MessageDigest.class, location));
        return withOid(digest, id, location);
    }

    /** A CMS SignerInfo declares its signature scheme and content digest independently. */
    @Nonnull
    static Algorithm cmsSignatureAlgorithm(
            @Nonnull AlgorithmIdentifier scheme,
            @Nonnull AlgorithmIdentifier digest,
            @Nonnull DetectionLocation location) {
        // PKCS#7 can identify just the key algorithm alongside the digest.
        var oid = scheme.getAlgorithm();
        if (X9ObjectIdentifiers.id_dsa.equals(oid)
                || PKCSObjectIdentifiers.rsaEncryption.equals(oid)) {
            Algorithm algorithm =
                    X9ObjectIdentifiers.id_dsa.equals(oid)
                            ? new DSA(location)
                            : new RSA(Signature.class, location);
            algorithm.put(digestAlgorithm(digest, location));
            return withOid(algorithm, scheme, location);
        }

        // The field establishes the role even for an unregistered signature OID.
        return signatureAlgorithm(scheme, location)
                .orElseGet(() ->
                        withOid(
                                new Algorithm(oid.getId(), Signature.class, location),
                                scheme,
                                location));
    }

    /**
     * A signature scheme with the parameters it declares. One the shared mappers do not know keeps
     * its registered name.
     */
    @Nonnull
    public static Optional<Algorithm> signatureAlgorithm(
            @Nonnull AlgorithmIdentifier id, @Nonnull DetectionLocation location) {
        String oid = id.getAlgorithm().getId();
        @Nullable RSASSAPSSparams pss = pssParameters(id);
        if (pss != null) {
            String hash = pss.getHashAlgorithm().getAlgorithm().getId();
            return SIGNATURES
                    .map(oid, hash, location)
                    .node()
                    .map(signature -> withPssParameters(signature, pss, location));
        }

        String name = NAMES.getAlgorithmName(id);
        return SIGNATURES
                .parse(oid, location)
                .or(() ->
                        NAMED_SIGNATURES
                                .parse(name, location)
                                .filter(Algorithm.class::isInstance)
                                .map(Algorithm.class::cast))
                .or(() ->
                        name.equals(oid)
                                ? Optional.empty()
                                : Optional.of(new Algorithm(name, Signature.class, location)))
                .map(algorithm -> withOid(algorithm, id, location));
    }

    /**
     * The parameters of an RSASSA-PSS identifier. RFC 4055 defaults apply only to fields omitted
     * from a readable sequence, so absent or malformed parameters leave the hash unknown.
     */
    @Nullable private static RSASSAPSSparams pssParameters(@Nonnull AlgorithmIdentifier id) {
        if (!PKCSObjectIdentifiers.id_RSASSA_PSS.equals(id.getAlgorithm())
                || id.getParameters() == null
                || !(id.getParameters().toASN1Primitive() instanceof ASN1Sequence sequence)) {
            return null;
        }

        try {
            return RSASSAPSSparams.getInstance(sequence);
        } catch (RuntimeException malformed) {
            return null;
        }
    }

    @Nonnull
    private static Algorithm withPssParameters(
            @Nonnull Algorithm signature,
            @Nonnull RSASSAPSSparams pss,
            @Nonnull DetectionLocation location) {
        putHash(signature, pss, location);

        // The mask declares its own hash. An unreadable one still identifies the function.
        AlgorithmIdentifier mask = pss.getMaskGenAlgorithm();
        SIGNATURES
                .mapMaskGenAlgorithm(mask.getAlgorithm().getId(), maskHash(mask), location)
                .node()
                .ifPresent(signature::put);

        // ASN.1 counts the salt in octets, the model in bits.
        BigInteger salt = pss.getSaltLength().multiply(BigInteger.valueOf(Byte.SIZE));
        if (salt.signum() >= 0 && salt.bitLength() < Integer.SIZE) {
            signature.put(new SaltLength(salt.intValue(), location));
        }
        return signature;
    }

    /** A declared hash without a typed model still appears under its registered name or OID. */
    private static void putHash(
            @Nonnull Algorithm algorithm,
            @Nonnull RSASSAPSSparams pss,
            @Nonnull DetectionLocation location) {
        if (algorithm instanceof RSAssaPSS scheme && scheme.getDigest().isEmpty()) {
            scheme.put(digestAlgorithm(pss.getHashAlgorithm(), location));
        }
    }

    @Nullable private static String maskHash(@Nonnull AlgorithmIdentifier mask) {
        try {
            return AlgorithmIdentifier.getInstance(mask.getParameters()).getAlgorithm().getId();
        } catch (RuntimeException unreadable) {
            // This also covers missing parameters.
            return null;
        }
    }

    @Nullable private static ASN1ObjectIdentifier curveOid(@Nullable ASN1Encodable parameters) {
        if (parameters == null) {
            return null;
        }

        return switch (parameters.toASN1Primitive()) {
            case ASN1ObjectIdentifier oid -> oid;
            case ASN1Sequence sequence -> explicitCurveOid(sequence);
            default -> null;
        };
    }

    @Nullable private static ASN1ObjectIdentifier explicitCurveOid(@Nonnull ASN1Sequence sequence) {
        try {
            // Filter named curves by their equation before loading the full parameters.
            X9ECParameters explicit = X9ECParameters.getInstance(sequence);
            var names = ECNamedCurveTable.getNames();
            while (names.hasMoreElements()) {
                String name = (String) names.nextElement();
                @Nullable X9ECParametersHolder candidate = ECNamedCurveTable.getByNameLazy(name);
                if (candidate == null || !candidate.getCurve().equals(explicit.getCurve())) {
                    continue;
                }

                // The same curve equation can have a different generator. Compare points, not
                // their encodings, since either generator can be compressed.
                X9ECParameters named = candidate.getParameters();
                if (named.getN().equals(explicit.getN()) && named.getG().equals(explicit.getG())) {
                    return ECNamedCurveTable.getOID(name);
                }
            }
        } catch (RuntimeException malformed) {
            // Unreadable parameters or an invalid generator still identify an EC key.
        }

        return null;
    }

    @Nonnull
    private static <A extends IAlgorithm> A withOid(
            @Nonnull A algorithm,
            @Nonnull AlgorithmIdentifier id,
            @Nonnull DetectionLocation location) {
        // Keep the parsed OID even when the mapper only knows the algorithm by name.
        algorithm.put(new Oid(id.getAlgorithm().getId(), location));
        return algorithm;
    }
}
