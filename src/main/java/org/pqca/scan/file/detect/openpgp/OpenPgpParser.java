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
package org.pqca.scan.file.detect.openpgp;

import com.ibm.mapper.mapper.openpgp.OpenPgpS2kMapper.Specifier;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.PacketTags;
import org.bouncycastle.bcpg.S2K;
import org.bouncycastle.bcpg.SecretKeyPacket;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyConverter;

/** Reads armored and binary key rings without decrypting secret packets or exporting user IDs. */
final class OpenPgpParser {
    private OpenPgpParser() {}

    /** A primary key or subkey. Only the public part and packet metadata leave the parser. */
    record OpenPgpKey(
            @Nonnull SubjectPublicKeyInfo info,
            int algorithmTag,
            int bits,
            boolean secret,
            @Nullable OpenPgpProtection protection) {}

    /**
     * The usage octet, cipher and mode IDs, and optional string-to-key parameters of one packet.
     */
    record OpenPgpProtection(int usage, int cipher, int aead, @Nullable Specifier s2k) {}

    @Nonnull
    static List<OpenPgpKey> parse(@Nonnull byte[] bytes) throws IOException {
        // Use the same packet reader for armored and binary input.
        var keys = new ArrayList<OpenPgpKey>();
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
        @Nonnull
        private static final JcaPGPKeyConverter INSTANCE =
                new JcaPGPKeyConverter().setProvider(new BouncyCastleProvider());
    }

    private static void add(
            @Nonnull List<OpenPgpKey> keys,
            @Nonnull PGPPublicKey key,
            @Nullable PGPSecretKey secret) {
        try {
            var publicKey = Converter.INSTANCE.getPublicKey(key);
            keys.add(
                    new OpenPgpKey(
                            SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()),
                            key.getAlgorithm(),
                            key.getBitStrength(),
                            secret != null,
                            protection(secret)));
        } catch (PGPException unsupported) {
            // A subkey the provider cannot convert need not hide the other keys in the ring.
        }
    }

    @Nullable private static OpenPgpProtection protection(@Nullable PGPSecretKey secret) {
        if (secret == null || secret.getS2KUsage() == SecretKeyPacket.USAGE_NONE) {
            return null;
        }

        return new OpenPgpProtection(
                secret.getS2KUsage(),
                secret.getKeyEncryptionAlgorithm(),
                secret.getAEADKeyEncryptionAlgorithm(),
                specifier(secret.getS2K()));
    }

    @Nullable private static Specifier specifier(@Nullable S2K s2k) {
        if (s2k == null) {
            return null;
        }

        // Argon2 carries its own cost parameters instead of a hash iteration count.
        if (s2k.getType() == S2K.ARGON_2) {
            return Specifier.argon2(
                    s2k.getPasses(), s2k.getParallelism(), s2k.getMemorySizeExponent());
        }

        // Bouncy Castle expands the encoded count to octets hashed, not digest rounds.
        long octets = s2k.getType() == S2K.SALTED_AND_ITERATED ? s2k.getIterationCount() : 0;
        return new Specifier(s2k.getType(), s2k.getHashAlgorithm(), octets);
    }
}
