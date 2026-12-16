package org.pqca.detect.keys;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.PacketTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyConverter;
import org.pqca.detect.keys.DecodedMaterial.OpenPgpCipher;
import org.pqca.detect.keys.DecodedMaterial.OpenPgpKey;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/** Reads armored and binary key rings without decrypting secret packets or exporting user IDs. */
final class OpenPgpDecoder {
    private OpenPgpDecoder() {}

    @Nonnull
    static List<DecodedMaterial> decode(@Nonnull byte[] bytes) throws IOException {
        var keys = new ArrayList<DecodedMaterial>();
        var fingerprints = new BcKeyFingerprintCalculator();
        try (var input = PGPUtil.getDecoderStream(new ByteArrayInputStream(bytes))) {
            var packets = BCPGInputStream.wrap(input);
            // Each ring consumes one primary key and its subkeys. A file can contain several rings.
            int tag;
            while ((tag = packets.skipMarkerAndPaddingPackets()) != -1) {
                if (tag == PacketTags.SECRET_KEY) {
                    var ring = new PGPSecretKeyRing(packets, fingerprints);
                    for (PGPSecretKey key : ring) {
                        // An offline primary key can leave just its public half in the export.
                        add(keys, key.getPublicKey(), key.isPrivateKeyEmpty() ? null : key);
                    }
                    ring.getExtraPublicKeys().forEachRemaining(key -> add(keys, key, null));
                } else if (tag == PacketTags.PUBLIC_KEY) {
                    for (PGPPublicKey key : new PGPPublicKeyRing(packets, fingerprints)) {
                        add(keys, key, null);
                    }
                } else {
                    // Messages, detached signatures and unrelated binary files are not key rings.
                    return List.of();
                }
            }
            return keys;
        } catch (PGPException malformed) {
            throw new IOException("Unreadable OpenPGP key ring", malformed);
        }
    }

    // Initialize the provider only when a key packet has been parsed, not for every binary file.
    private static final class Converter {
        @Nonnull private static final JcaPGPKeyConverter INSTANCE =
                new JcaPGPKeyConverter().setProvider(new BouncyCastleProvider());
    }

    private static void add(
            @Nonnull List<DecodedMaterial> keys,
            @Nonnull PGPPublicKey key,
            @Nullable PGPSecretKey secret) {
        @Nullable OpenPgpCipher protection = null;
        if (secret != null && secret.getKeyEncryptionAlgorithm() != SymmetricKeyAlgorithmTags.NULL) {
            protection =
                    new OpenPgpCipher(
                            secret.getKeyEncryptionAlgorithm(), secret.getAEADKeyEncryptionAlgorithm());
        }
        try {
            var publicKey = Converter.INSTANCE.getPublicKey(key);
            keys.add(
                    new OpenPgpKey(
                            SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()),
                            key.getAlgorithm(),
                            key.getBitStrength(),
                            secret != null,
                            protection));
        } catch (PGPException unsupported) {
            // A subkey the provider cannot convert need not hide the other keys in the ring.
        }
    }
}
