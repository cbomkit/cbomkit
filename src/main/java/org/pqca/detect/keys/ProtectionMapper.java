package org.pqca.detect.keys;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.mapper.mapper.openssh.OpenSshCipherMapper;
import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.ibm.mapper.mapper.pkcs.Pkcs8PbeMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.BCryptPBKDF;
import com.ibm.mapper.model.algorithms.Blowfish;
import com.ibm.mapper.model.algorithms.Camellia;
import com.ibm.mapper.model.algorithms.PBES2;
import com.ibm.mapper.model.algorithms.PBKDF2;
import com.ibm.mapper.model.algorithms.Twofish;
import com.ibm.mapper.model.algorithms.cast.CAST128;
import com.ibm.mapper.model.mode.CFB;
import com.ibm.mapper.model.mode.EAX;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.mode.OCB;
import com.ibm.mapper.utils.DetectionLocation;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.KeyDerivationFunc;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.bcpg.SymmetricKeyUtils;
import org.pqca.detect.keys.DecodedMaterial.OpenPgpCipher;
import org.pqca.detect.keys.DecodedMaterial.OpenSshCipher;
import org.pqca.detect.keys.DecodedMaterial.PemCipher;
import org.pqca.detect.keys.DecodedMaterial.Pkcs8Scheme;
import org.pqca.detect.keys.DecodedMaterial.Protection;

/**
 * Maps an envelope's encryption to the key's securedBy, never to the key's own algorithm.
 * Unknown schemes and ciphers keep their name or OID without guessed parameters.
 */
final class ProtectionMapper {
    @Nonnull private static final String PBKDF2_OID = PKCSObjectIdentifiers.id_PBKDF2.getId();
    @Nonnull private static final Pkcs8PbeMapper PKCS8 = new Pkcs8PbeMapper();
    @Nonnull private static final OpenSslCipherMapper OPENSSL = new OpenSslCipherMapper();
    @Nonnull private static final OpenSshCipherMapper OPENSSH = new OpenSshCipherMapper();

    private ProtectionMapper() {}

    @Nonnull
    static SecuredBy securedBy(
            @Nonnull Protection protection, @Nonnull DetectionLocation location) {
        return switch (protection) {
            case Pkcs8Scheme pkcs8 -> new SecuredBy(pkcs8(pkcs8.scheme(), location));
            case PemCipher pem -> new SecuredBy(openSsl(pem.cipher().strip(), location));
            case OpenSshCipher ssh -> openSsh(ssh, location);
            case OpenPgpCipher pgp -> new SecuredBy(openPgp(pgp, location));
        };
    }

    @Nonnull
    private static Algorithm openSsl(@Nonnull String name, @Nonnull DetectionLocation location) {
        return OPENSSL.parse(name, location)
                .filter(Algorithm.class::isInstance)
                .map(Algorithm.class::cast)
                .orElseGet(() -> unknown(name, location));
    }

    @Nonnull
    private static Algorithm openPgp(
            @Nonnull OpenPgpCipher protection, @Nonnull DetectionLocation location) {
        Mode mode =
                switch (protection.aead()) {
                    case 0 -> new CFB(location);
                    case AEADAlgorithmTags.EAX -> new EAX(location);
                    case AEADAlgorithmTags.OCB -> new OCB(location);
                    case AEADAlgorithmTags.GCM -> new GCM(location);
                    default -> new Mode("OpenPGP-AEAD-" + protection.aead(), location);
                };
        int cipher = protection.cipher();
        return switch (cipher) {
            case SymmetricKeyAlgorithmTags.AES_128,
                    SymmetricKeyAlgorithmTags.AES_192,
                    SymmetricKeyAlgorithmTags.AES_256 ->
                    new AES(SymmetricKeyUtils.getKeyLengthInBits(cipher), mode, location);
            case SymmetricKeyAlgorithmTags.CAMELLIA_128,
                    SymmetricKeyAlgorithmTags.CAMELLIA_192,
                    SymmetricKeyAlgorithmTags.CAMELLIA_256 ->
                    new Camellia(SymmetricKeyUtils.getKeyLengthInBits(cipher), mode, location);
            case SymmetricKeyAlgorithmTags.TWOFISH -> new Twofish(256, mode, location);
            case SymmetricKeyAlgorithmTags.CAST5 -> new CAST128(128, mode, location);
            case SymmetricKeyAlgorithmTags.BLOWFISH -> new Blowfish(128, mode, location);
            // These legacy ciphers use CFB. The shared mapper accounts for DES parity bits.
            case SymmetricKeyAlgorithmTags.TRIPLE_DES -> openSsl("DES-EDE3-CFB", location);
            case SymmetricKeyAlgorithmTags.DES -> openSsl("DES-CFB", location);
            case SymmetricKeyAlgorithmTags.IDEA -> openSsl("IDEA-CFB", location);
            case SymmetricKeyAlgorithmTags.SAFER -> unknown("SAFER-128-CFB", location);
            default -> unknown("OpenPGP-cipher-" + cipher, location);
        };
    }

    @Nonnull
    private static SecuredBy openSsh(@Nonnull OpenSshCipher ssh, @Nonnull DetectionLocation location) {
        Algorithm cipher =
                OPENSSH.parse(ssh.cipher(), location).orElseGet(() -> unknown(ssh.cipher(), location));
        if (!ssh.kdf().equals("bcrypt")) {
            return new SecuredBy(cipher);
        }
        // The key owns the KDF dependency: keys sharing a cipher can use different round counts.
        BCryptPBKDF kdf =
                ssh.rounds() == null
                        ? new BCryptPBKDF(location)
                        : new BCryptPBKDF(ssh.rounds(), location);
        return SecuredBy.withKdf(cipher, kdf);
    }

    @Nonnull
    private static Algorithm pkcs8(
            @Nonnull AlgorithmIdentifier scheme, @Nonnull DetectionLocation location) {
        String oid = scheme.getAlgorithm().getId();
        if (PBES2.OID.equals(oid)) {
            return pbes2(scheme.getParameters(), location);
        }
        return PKCS8.parse(oid, location).orElseGet(() -> unknownOid(oid, location));
    }

    @Nonnull
    private static Algorithm pbes2(
            @Nullable ASN1Encodable encoded, @Nonnull DetectionLocation location) {
        if (encoded == null) {
            return new PBES2(location);
        }
        String kdfOid;
        @Nullable String prfOid;
        String cipherOid;
        try {
            PBES2Parameters parameters = PBES2Parameters.getInstance(encoded);
            KeyDerivationFunc kdf = parameters.getKeyDerivationFunc();
            kdfOid = kdf.getAlgorithm().getId();
            cipherOid = parameters.getEncryptionScheme().getAlgorithm().getId();
            if (PBKDF2_OID.equals(kdfOid)) {
                PBKDF2Params pbkdf2 = PBKDF2Params.getInstance(kdf.getParameters());
                prfOid = pbkdf2.isDefaultPrf() ? null : pbkdf2.getPrf().getAlgorithm().getId();
            } else {
                prfOid = null;
            }
        } catch (RuntimeException malformed) {
            return new PBES2(location);
        }
        Algorithm scheme =
                PKCS8.parse(PBES2.OID, kdfOid, prfOid, cipherOid, location)
                        .orElseGet(() -> partialPbes2(kdfOid, prfOid, cipherOid, location));
        // Preserve the CLI's OIDs for the scheme, KDF and cipher. The shared mapper also
        // attaches one to PBKDF2's nested HMAC, even when the PRF was implicit.
        scheme.hasChildOfType(PasswordBasedKeyDerivationFunction.class)
                .flatMap(kdf -> kdf.hasChildOfType(Mac.class))
                .ifPresent(mac -> mac.removeChildOfType(Oid.class));
        return scheme;
    }

    @Nonnull
    private static Algorithm partialPbes2(
            @Nonnull String kdfOid,
            @Nullable String prfOid,
            @Nonnull String cipherOid,
            @Nonnull DetectionLocation location) {
        // The mapper only accepts complete pairs. Resolve each part with a known counterpart
        // and copy only the part named by the envelope, never the counterpart.
        PBES2 scheme = new PBES2(location);
        String knownCipher = NISTObjectIdentifiers.id_aes128_CBC.getId();
        scheme.put(
                PKCS8.parse(PBES2.OID, kdfOid, prfOid, knownCipher, location)
                        .flatMap(pair -> pair.hasChildOfType(PasswordBasedKeyDerivationFunction.class))
                        .orElseGet(() -> unmappedKdf(kdfOid, location)));
        scheme.put(
                PKCS8.parse(PBES2.OID, PBKDF2_OID, null, cipherOid, location)
                        .flatMap(pair -> pair.hasChildOfType(BlockCipher.class))
                        .orElseGet(() -> unknownOid(cipherOid, location)));
        return scheme;
    }

    @Nonnull
    private static Algorithm unmappedKdf(@Nonnull String oid, @Nonnull DetectionLocation location) {
        Algorithm algorithm;
        if (PBKDF2_OID.equals(oid)) {
            // An unrecognized PRF is not the same as an omitted one.
            algorithm = new PBKDF2(location);
        } else {
            algorithm = new Algorithm(oid, PasswordBasedKeyDerivationFunction.class, location);
            algorithm.put(new Unknown(location));
        }
        algorithm.put(new Oid(oid, location));
        return algorithm;
    }

    @Nonnull
    private static Algorithm unknownOid(@Nonnull String oid, @Nonnull DetectionLocation location) {
        Algorithm algorithm = unknown(oid, location);
        algorithm.put(new Oid(oid, location));
        return algorithm;
    }

    @Nonnull
    private static Algorithm unknown(@Nonnull String name, @Nonnull DetectionLocation location) {
        Algorithm algorithm = new Algorithm(name, Unknown.class, location);
        algorithm.put(new Unknown(location));
        return algorithm;
    }
}
