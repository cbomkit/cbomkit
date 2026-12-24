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

import com.ibm.mapper.mapper.jca.JcaAlgorithmMapper;
import com.ibm.mapper.mapper.jca.JcaCurveMapper;
import com.ibm.mapper.mapper.jca.JcaMessageDigestMapper;
import com.ibm.mapper.mapper.jca.JcaSignatureMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ECParametersHolder;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;

/** Decodes ASN.1 parameters for the shared JCA mappers and preserves the encoded algorithm OID. */
public final class Asn1AlgorithmMapper {
    @Nonnull
    private static final DefaultAlgorithmNameFinder NAMES = new DefaultAlgorithmNameFinder();

    @Nonnull private static final JcaAlgorithmMapper ALGORITHMS = new JcaAlgorithmMapper();
    @Nonnull private static final JcaCurveMapper CURVES = new JcaCurveMapper();
    @Nonnull private static final JcaMessageDigestMapper DIGESTS = new JcaMessageDigestMapper();
    @Nonnull private static final JcaSignatureMapper SIGNATURES = new JcaSignatureMapper();

    private Asn1AlgorithmMapper() {}

    /** The algorithm of a key, including its curve when the parameters identify one. */
    @Nonnull
    public static Optional<IAlgorithm> keyAlgorithm(
            @Nonnull AlgorithmIdentifier id, @Nonnull DetectionLocation location) {
        // EC keys share one algorithm OID. Their parameters identify the curve.
        boolean ec = X9ObjectIdentifiers.id_ecPublicKey.equals(id.getAlgorithm());
        @Nullable ASN1ObjectIdentifier curve = ec ? curveOid(id.getParameters()) : null;
        Optional<IAlgorithm> algorithm =
                Optional.ofNullable(curve).flatMap(oid -> CURVES.parse(oid.getId(), location));

        // Keep the generic EC type when the parameters do not identify a known curve.
        if (algorithm.isEmpty()) {
            String name = ec ? "EC" : NAMES.getAlgorithmName(id);
            algorithm =
                    ALGORITHMS
                            .parse(name, location)
                            .filter(IAlgorithm.class::isInstance)
                            .map(IAlgorithm.class::cast);
        }

        return algorithm.map(key -> withOid(key, id, location));
    }

    /** A digest explicitly identified by its ASN.1 field, even for an unregistered OID. */
    @Nonnull
    public static Algorithm digestAlgorithm(
            @Nonnull AlgorithmIdentifier id, @Nonnull DetectionLocation location) {
        String name = NAMES.getAlgorithmName(id);
        Algorithm digest =
                DIGESTS.parse(name, location)
                        .filter(Algorithm.class::isInstance)
                        .map(Algorithm.class::cast)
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

    /** A signature scheme the shared mappers do not know keeps its registered name. */
    @Nonnull
    public static Optional<Algorithm> signatureAlgorithm(
            @Nonnull AlgorithmIdentifier id, @Nonnull DetectionLocation location) {
        String name = NAMES.getAlgorithmName(id);
        return SIGNATURES
                .parse(name, location)
                .filter(Algorithm.class::isInstance)
                .map(Algorithm.class::cast)
                .or(() ->
                        name.equals(id.getAlgorithm().getId())
                                ? Optional.empty()
                                : Optional.of(new Algorithm(name, Signature.class, location)))
                .map(algorithm -> withOid(algorithm, id, location));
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
