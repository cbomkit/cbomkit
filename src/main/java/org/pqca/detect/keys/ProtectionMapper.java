package org.pqca.detect.keys;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.mapper.mapper.jca.JcaMessageDigestMapper;
import com.ibm.mapper.mapper.jca.JcaPBKDFMapper;
import com.ibm.mapper.mapper.jca.JcaPasswordBasedEncryptionMapper;
import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Cipher;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.algorithms.PBES2;
import com.ibm.mapper.model.algorithms.PBKDF2;
import com.ibm.mapper.model.algorithms.PKCS12PBE;
import com.ibm.mapper.model.algorithms.Scrypt;
import com.ibm.mapper.utils.DetectionLocation;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.misc.MiscObjectIdentifiers;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.KeyDerivationFunc;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.pqca.detect.keys.DecodedMaterial.OpenSshCipher;
import org.pqca.detect.keys.DecodedMaterial.PemCipher;
import org.pqca.detect.keys.DecodedMaterial.Pkcs8Scheme;
import org.pqca.detect.keys.DecodedMaterial.Protection;

import java.util.Map;
import java.util.Optional;

/**
 * Maps how an envelope encrypts a private key to the algorithm reported as the key's securedBy,
 * never as its own algorithm. Every cipher is named as OpenSSL names it, so the same cipher maps to
 * the same node from each envelope. A scheme or cipher the mappers do not know keeps its name or
 * OID without guessed parameters.
 */
// TODO(sonar-cryptography) Map the PKCS#5 and PKCS#12 schemes from their identifiers, and the
//  OpenSSH cipher names, with shared mappers (cbomkit/sonar-cryptography#717, cbomkit-cli#11).
//  Until then they are translated here to names the JCA and OpenSSL mappers accept.
final class ProtectionMapper {
    /** An OpenSSL cipher name, and the key length a scheme fixes where the name does not, or 0. */
    private record OpenSslName(@Nonnull String name, int keyLength) {}

    @Nonnull private static final OpenSslCipherMapper CIPHERS = new OpenSslCipherMapper();
    @Nonnull private static final JcaPBKDFMapper PBKDFS = new JcaPBKDFMapper();
    @Nonnull private static final JcaMessageDigestMapper DIGESTS = new JcaMessageDigestMapper();

    @Nonnull
    private static final JcaPasswordBasedEncryptionMapper PBES1_SCHEMES =
            new JcaPasswordBasedEncryptionMapper();

    // RFC 8018 PRFs, by the JCA name of their HMAC.
    @Nonnull
    private static final Map<ASN1ObjectIdentifier, String> PRFS =
            Map.ofEntries(
                    Map.entry(PKCSObjectIdentifiers.id_hmacWithSHA1, "HmacSHA1"),
                    Map.entry(PKCSObjectIdentifiers.id_hmacWithSHA224, "HmacSHA224"),
                    Map.entry(PKCSObjectIdentifiers.id_hmacWithSHA256, "HmacSHA256"),
                    Map.entry(PKCSObjectIdentifiers.id_hmacWithSHA384, "HmacSHA384"),
                    Map.entry(PKCSObjectIdentifiers.id_hmacWithSHA512, "HmacSHA512"),
                    Map.entry(PKCSObjectIdentifiers.id_hmacWithSHA512_224, "HmacSHA512/224"),
                    Map.entry(PKCSObjectIdentifiers.id_hmacWithSHA512_256, "HmacSHA512/256"),
                    Map.entry(NISTObjectIdentifiers.id_hmacWithSHA3_224, "HmacSHA3-224"),
                    Map.entry(NISTObjectIdentifiers.id_hmacWithSHA3_256, "HmacSHA3-256"),
                    Map.entry(NISTObjectIdentifiers.id_hmacWithSHA3_384, "HmacSHA3-384"),
                    Map.entry(NISTObjectIdentifiers.id_hmacWithSHA3_512, "HmacSHA3-512"));

    // RFC 8018 and RFC 9579 PBES2 ciphers, by the short name OpenSSL gives their identifier.
    @Nonnull
    private static final Map<ASN1ObjectIdentifier, String> PBES2_CIPHERS =
            Map.of(
                    NISTObjectIdentifiers.id_aes128_CBC, "AES-128-CBC",
                    NISTObjectIdentifiers.id_aes192_CBC, "AES-192-CBC",
                    NISTObjectIdentifiers.id_aes256_CBC, "AES-256-CBC",
                    NISTObjectIdentifiers.id_aes128_GCM, "id-aes128-GCM",
                    NISTObjectIdentifiers.id_aes192_GCM, "id-aes192-GCM",
                    NISTObjectIdentifiers.id_aes256_GCM, "id-aes256-GCM",
                    PKCSObjectIdentifiers.des_EDE3_CBC, "DES-EDE3-CBC",
                    OIWObjectIdentifiers.desCBC, "DES-CBC",
                    PKCSObjectIdentifiers.RC2_CBC, "RC2-CBC");

    // RFC 8018 PBES1 schemes, by their JCA name.
    @Nonnull
    private static final Map<ASN1ObjectIdentifier, String> PBES1 =
            Map.of(
                    PKCSObjectIdentifiers.pbeWithMD2AndDES_CBC, "PBEWithMD2AndDES",
                    PKCSObjectIdentifiers.pbeWithMD2AndRC2_CBC, "PBEWithMD2AndRC2",
                    PKCSObjectIdentifiers.pbeWithMD5AndDES_CBC, "PBEWithMD5AndDES",
                    PKCSObjectIdentifiers.pbeWithMD5AndRC2_CBC, "PBEWithMD5AndRC2",
                    PKCSObjectIdentifiers.pbeWithSHA1AndDES_CBC, "PBEWithSHA1AndDES",
                    PKCSObjectIdentifiers.pbeWithSHA1AndRC2_CBC, "PBEWithSHA1AndRC2");

    // RFC 7292 appendix C schemes derive their key with SHA-1 and fix the cipher's key length.
    @Nonnull
    private static final Map<ASN1ObjectIdentifier, OpenSslName> PKCS12 =
            Map.of(
                    PKCSObjectIdentifiers.pbeWithSHAAnd128BitRC4, new OpenSslName("RC4", 128),
                    PKCSObjectIdentifiers.pbeWithSHAAnd40BitRC4, new OpenSslName("RC4-40", 0),
                    PKCSObjectIdentifiers.pbeWithSHAAnd3_KeyTripleDES_CBC,
                    new OpenSslName("DES-EDE3-CBC", 0),
                    PKCSObjectIdentifiers.pbeWithSHAAnd2_KeyTripleDES_CBC,
                    new OpenSslName("DES-EDE-CBC", 0),
                    PKCSObjectIdentifiers.pbeWithSHAAnd128BitRC2_CBC,
                    new OpenSslName("RC2-CBC", 128),
                    PKCSObjectIdentifiers.pbeWithSHAAnd40BitRC2_CBC,
                    new OpenSslName("RC2-40-CBC", 0));

    // The ciphers ssh -Q cipher lists, by their OpenSSL name. OpenSSH's chacha20-poly1305 combines
    // the same two primitives as RFC 8439, in a construction of its own.
    @Nonnull
    private static final Map<String, String> OPENSSH_CIPHERS =
            Map.of(
                    "aes128-ctr", "AES-128-CTR",
                    "aes192-ctr", "AES-192-CTR",
                    "aes256-ctr", "AES-256-CTR",
                    "aes128-cbc", "AES-128-CBC",
                    "aes192-cbc", "AES-192-CBC",
                    "aes256-cbc", "AES-256-CBC",
                    "aes128-gcm@openssh.com", "AES-128-GCM",
                    "aes256-gcm@openssh.com", "AES-256-GCM",
                    "chacha20-poly1305@openssh.com", "ChaCha20-Poly1305",
                    "3des-cbc", "DES-EDE3-CBC");

    private ProtectionMapper() {}

    @Nonnull
    static SecuredBy securedBy(
            @Nonnull Protection protection, @Nonnull DetectionLocation location) {
        // TODO(sonar-cryptography) Report the bcrypt KDF of an OpenSSH container once securedBy can
        //  name a cipher with the KDF that derives its key (cbomkit/sonar-cryptography#716,
        //  cbomkit-cli#10). OpenSSH names no scheme that would hold both, so only its cipher is
        //  reported.
        Algorithm algorithm =
                switch (protection) {
                    case Pkcs8Scheme pkcs8 -> pkcs8(pkcs8.scheme(), location);
                    // DEK-Info names the cipher as OpenSSL's EVP_get_cipherbyname accepts it.
                    case PemCipher pem -> cipher(pem.cipher().strip(), location);
                    case OpenSshCipher ssh ->
                            Optional.ofNullable(OPENSSH_CIPHERS.get(ssh.cipher()))
                                    .map(name -> cipher(name, location))
                                    .orElseGet(() -> unknown(ssh.cipher(), location));
                };
        return new SecuredBy(algorithm);
    }

    @Nonnull
    private static Algorithm pkcs8(
            @Nonnull AlgorithmIdentifier scheme, @Nonnull DetectionLocation location) {
        ASN1ObjectIdentifier oid = scheme.getAlgorithm();
        Optional<Algorithm> algorithm = Optional.empty();
        if (PKCSObjectIdentifiers.id_PBES2.equals(oid)) {
            algorithm = Optional.of(pbes2(scheme.getParameters(), location));
        } else if (PBES1.containsKey(oid)) {
            algorithm = asAlgorithm(PBES1_SCHEMES.parse(PBES1.get(oid), location));
        } else if (PKCS12.containsKey(oid)) {
            OpenSslName cipher = PKCS12.get(oid);
            algorithm =
                    DIGESTS.parse("SHA-1", location)
                            .flatMap(sha1 -> pkcs12(sha1, cipher, location));
        }
        return withOid(algorithm.orElseGet(() -> unknown(oid.getId(), location)), oid, location);
    }

    @Nonnull
    private static Optional<Algorithm> pkcs12(
            @Nonnull MessageDigest sha1,
            @Nonnull OpenSslName name,
            @Nonnull DetectionLocation location) {
        // TODO(sonar-cryptography) Drop this note once PKCS#12 schemes are named after their
        //  cipher (cbomkit/sonar-cryptography#718, cbomkit-cli#12). Until then two of them in one
        //  report merge into a single PKCS12 component.
        if (!(cipher(name.name(), location) instanceof Cipher cipher)) {
            return Optional.empty();
        }
        if (name.keyLength() > 0) {
            cipher.put(new KeyLength(name.keyLength(), location));
        }
        return Optional.of(new PKCS12PBE(sha1, cipher));
    }

    @Nonnull
    private static Algorithm pbes2(
            @Nullable ASN1Encodable encoded, @Nonnull DetectionLocation location) {
        PBES2 scheme = new PBES2(location);
        PBES2Parameters parameters;
        try {
            parameters = PBES2Parameters.getInstance(encoded);
        } catch (RuntimeException malformed) {
            // Report the scheme without the parts its parameters would name.
            return scheme;
        }

        // The scheme references its KDF and cipher, as RFC 8018 composes them.
        scheme.put(kdf(parameters.getKeyDerivationFunc(), location));
        ASN1ObjectIdentifier cipher = parameters.getEncryptionScheme().getAlgorithm();
        Algorithm algorithm =
                Optional.ofNullable(PBES2_CIPHERS.get(cipher))
                        .map(name -> cipher(name, location))
                        .orElseGet(() -> unknown(cipher.getId(), location));
        scheme.put(withOid(algorithm, cipher, location));
        return scheme;
    }

    @Nonnull
    private static Algorithm kdf(
            @Nonnull KeyDerivationFunc kdf, @Nonnull DetectionLocation location) {
        ASN1ObjectIdentifier oid = kdf.getAlgorithm();
        Algorithm algorithm;
        if (PKCSObjectIdentifiers.id_PBKDF2.equals(oid)) {
            algorithm = pbkdf2(kdf.getParameters(), location);
        } else if (MiscObjectIdentifiers.id_scrypt.equals(oid)) {
            algorithm = new Scrypt(location);
        } else {
            // The field names a KDF by definition, even when its identifier is unknown.
            algorithm =
                    new Algorithm(oid.getId(), PasswordBasedKeyDerivationFunction.class, location);
            algorithm.put(new Unknown(location));
        }
        return withOid(algorithm, oid, location);
    }

    @Nonnull
    private static Algorithm pbkdf2(
            @Nullable ASN1Encodable encoded, @Nonnull DetectionLocation location) {
        // An absent PRF means HMAC-SHA-1. An unknown PRF leaves PBKDF2 without one.
        @Nullable String prf;
        try {
            prf = PRFS.get(PBKDF2Params.getInstance(encoded).getPrf().getAlgorithm());
        } catch (RuntimeException malformed) {
            prf = null;
        }
        return Optional.ofNullable(prf)
                .flatMap(mac -> asAlgorithm(PBKDFS.parse("PBKDF2With" + mac, location)))
                .orElseGet(() -> new PBKDF2(location));
    }

    @Nonnull
    private static Algorithm cipher(@Nonnull String name, @Nonnull DetectionLocation location) {
        return asAlgorithm(CIPHERS.parse(name, location)).orElseGet(() -> unknown(name, location));
    }

    @Nonnull
    private static Optional<Algorithm> asAlgorithm(@Nonnull Optional<?> node) {
        return node.filter(Algorithm.class::isInstance).map(Algorithm.class::cast);
    }

    @Nonnull
    private static Algorithm unknown(@Nonnull String name, @Nonnull DetectionLocation location) {
        // The node the JCA mappers return for a name they do not know.
        Algorithm algorithm = new Algorithm(name, Unknown.class, location);
        algorithm.put(new Unknown(location));
        return algorithm;
    }

    @Nonnull
    private static Algorithm withOid(
            @Nonnull Algorithm algorithm,
            @Nonnull ASN1ObjectIdentifier oid,
            @Nonnull DetectionLocation location) {
        algorithm.put(new Oid(oid.getId(), location));
        return algorithm;
    }
}
