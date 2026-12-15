package org.pqca.detect.keys;

import jakarta.annotation.Nonnull;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.utils.DetectionLocation;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.RSAPrivateKey;
import org.bouncycastle.asn1.pkcs.RSAPublicKey;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.pqca.detect.keys.DecodedMaterial.DecodedCertificate;
import org.pqca.detect.keys.DecodedMaterial.DecodedPrivateKey;
import org.pqca.detect.keys.DecodedMaterial.DecodedPublicKey;
import org.pqca.detect.keys.DecodedMaterial.EncryptedPrivateKey;
import org.pqca.detect.keys.DecodedMaterial.OpenSshPrivateKey;
import org.pqca.detect.mapping.AlgorithmIdentifiers;

import java.io.IOException;
import java.math.BigInteger;
import java.util.Map;

import javax.security.auth.x500.X500Principal;

/** Maps decoded keys and certificates to the shared mapper's key and certificate nodes. */
final class MaterialMapper {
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

    @Nonnull
    static INode map(@Nonnull DecodedMaterial material, @Nonnull DetectionLocation location)
            throws IOException {
        return switch (material) {
            case DecodedCertificate certificate ->
                    certificate(certificate.holder(), certificate.format(), location);
            case DecodedPublicKey key -> publicKey(key.info(), location);
            case DecodedPrivateKey key -> privateKey(key.info(), key.format(), location);
            // The envelope hides the key algorithm. Never infer it from the encryption scheme.
            case EncryptedPrivateKey key ->
                    new PrivateKey(
                            location,
                            key.format(),
                            key.keyType() == null
                                    ? null
                                    : AlgorithmIdentifiers.keyAlgorithm(key.keyType(), location)
                                            .orElse(null));
            case OpenSshPrivateKey key -> openSshPrivateKey(key, location);
        };
    }

    @Nonnull
    private static Certificate certificate(
            @Nonnull X509CertificateHolder holder,
            @Nonnull String format,
            @Nonnull DetectionLocation location)
            throws IOException {
        // TODO(sonar-cryptography) Supply the certificate's fingerprint as its identity once the
        //  output module merges certificates by it (cbomkit/sonar-cryptography#693). Until then the
        //  same certificate in two files is reported as two components.
        // The subject key and the issuer's signature algorithm can belong to different families.
        return new Certificate(
                location,
                null,
                name(holder.getSubject()),
                name(holder.getIssuer()),
                holder.getNotBefore().toInstant(),
                holder.getNotAfter().toInstant(),
                format,
                publicKey(holder.getSubjectPublicKeyInfo(), location),
                AlgorithmIdentifiers.signatureAlgorithm(holder.getSignatureAlgorithm(), location)
                        .orElse(null));
    }

    @Nonnull
    private static String name(@Nonnull X500Name name) throws IOException {
        return new X500Principal(name.getEncoded()).getName(X500Principal.RFC2253, DN_KEYWORDS);
    }

    @Nonnull
    private static PublicKey publicKey(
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
        return withRsaLength(key, id, () -> rsaModulus(info), location);
    }

    @Nonnull
    private static PrivateKey privateKey(
            @Nonnull PrivateKeyInfo info,
            @Nonnull String format,
            @Nonnull DetectionLocation location) {
        AlgorithmIdentifier id = info.getPrivateKeyAlgorithm();
        PrivateKey key =
                new PrivateKey(
                        location, format, AlgorithmIdentifiers.keyAlgorithm(id, location).orElse(null));
        return withRsaLength(
                key,
                id,
                () -> RSAPrivateKey.getInstance(info.parsePrivateKey()).getModulus(),
                location);
    }

    @Nonnull
    private static PrivateKey openSshPrivateKey(
            @Nonnull OpenSshPrivateKey key, @Nonnull DetectionLocation location) {
        SubjectPublicKeyInfo info = key.publicKey();
        if (info == null) {
            return new PrivateKey(location, "OpenSSH");
        }
        AlgorithmIdentifier id = info.getAlgorithm();
        PrivateKey privateKey =
                new PrivateKey(
                        location,
                        "OpenSSH",
                        AlgorithmIdentifiers.keyAlgorithm(id, location).orElse(null));
        return withRsaLength(privateKey, id, () -> rsaModulus(info), location);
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
    private static <K extends Key> K withRsaLength(
            @Nonnull K key,
            @Nonnull AlgorithmIdentifier id,
            @Nonnull Modulus modulus,
            @Nonnull DetectionLocation location) {
        // The output copies a key's length to its algorithm, e.g. RSA-2048.
        if (PKCSObjectIdentifiers.rsaEncryption.equals(id.getAlgorithm())) {
            try {
                key.put(new KeyLength(modulus.read().bitLength(), location));
            } catch (IOException | RuntimeException unreadable) {
                // Report the key without a size.
            }
        }
        return key;
    }
}
