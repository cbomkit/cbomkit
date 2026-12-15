package org.pqca.detect.mapping;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.mapper.mapper.jca.JcaAlgorithmMapper;
import com.ibm.mapper.mapper.jca.JcaCurveMapper;
import com.ibm.mapper.mapper.jca.JcaSignatureMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.utils.DetectionLocation;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.operator.DefaultAlgorithmNameFinder;

import java.util.Optional;

/**
 * Maps ASN.1 algorithm identifiers from keys and certificates to shared mapper nodes.
 *
 * <p>The shared mappers take JCA-style names, so an identifier is first named by Bouncy Castle.
 * Every mapping returned here carries the identifier's OID.
 */
public final class AlgorithmIdentifiers {
    @Nonnull
    private static final DefaultAlgorithmNameFinder NAMES = new DefaultAlgorithmNameFinder();

    @Nonnull private static final JcaAlgorithmMapper ALGORITHMS = new JcaAlgorithmMapper();
    @Nonnull private static final JcaCurveMapper CURVES = new JcaCurveMapper();
    @Nonnull private static final JcaSignatureMapper SIGNATURES = new JcaSignatureMapper();

    private AlgorithmIdentifiers() {}

    /** The algorithm of a key, or nothing if the shared mappers do not know it. */
    @Nonnull
    public static Optional<IAlgorithm> keyAlgorithm(
            @Nonnull AlgorithmIdentifier id, @Nonnull DetectionLocation location) {
        return ellipticCurve(id, location)
                .or(() -> byName(NAMES.getAlgorithmName(id), location))
                .map(algorithm -> withOid(algorithm, id, location));
    }

    /** The algorithm of a key whose identifier is unknown but whose type is named, e.g. RSA. */
    @Nonnull
    public static Optional<IAlgorithm> keyAlgorithm(
            @Nonnull String name, @Nonnull DetectionLocation location) {
        return byName(name, location);
    }

    /**
     * The signature algorithm an issuer used. A scheme the shared mappers do not know keeps its
     * registered name, so a certificate still references it.
     */
    @Nonnull
    public static Optional<Algorithm> signatureAlgorithm(
            @Nonnull AlgorithmIdentifier id, @Nonnull DetectionLocation location) {
        String name = NAMES.getAlgorithmName(id);
        Optional<Algorithm> known =
                SIGNATURES
                        .parse(name, location)
                        .filter(Algorithm.class::isInstance)
                        .map(Algorithm.class::cast)
                        .filter(algorithm -> algorithm.is(Signature.class));
        Optional<Algorithm> algorithm =
                known.or(
                        () ->
                                name.equals(id.getAlgorithm().getId())
                                        ? Optional.empty()
                                        : Optional.of(new Algorithm(name, Signature.class, location)));
        return algorithm.map(a -> withOid(a, id, location));
    }

    @Nonnull
    private static Optional<IAlgorithm> ellipticCurve(
            @Nonnull AlgorithmIdentifier id, @Nonnull DetectionLocation location) {
        if (!X9ObjectIdentifiers.id_ecPublicKey.equals(id.getAlgorithm())) {
            return Optional.empty();
        }

        // Map a named curve through the same mapper as source scans. Explicit or unknown curve
        // parameters still identify an EC key.
        Optional<IAlgorithm> curve = Optional.empty();
        if (id.getParameters() instanceof ASN1ObjectIdentifier oid) {
            @Nullable String name = ECNamedCurveTable.getName(oid);
            curve = CURVES.parse(name == null ? oid.getId() : name, location).map(IAlgorithm.class::cast);
        }
        return curve.or(() -> byName("EC", location));
    }

    @Nonnull
    private static Optional<IAlgorithm> byName(
            @Nonnull String name, @Nonnull DetectionLocation location) {
        return ALGORITHMS
                .parse(name, location)
                .filter(IAlgorithm.class::isInstance)
                .map(IAlgorithm.class::cast);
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
