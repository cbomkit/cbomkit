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
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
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
import org.pqca.scan.file.detect.ArmoredMaterialContext;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.material.ObservedOpenPgpKey;

/** Reads OpenPGP keys and signatures without decrypting packets or exporting user IDs. */
final class OpenPgpParser {
    private static final HexFormat HEX = HexFormat.of().withUpperCase();

    private OpenPgpParser() {}

    /** A primary key or subkey. Only the public part and packet metadata leave the parser. */
    record OpenPgpKey(
            @Nonnull SubjectPublicKeyInfo info,
            @Nonnull String keyId,
            @Nonnull String fingerprint,
            int algorithmTag,
            int bits,
            boolean secret,
            @Nullable OpenPgpProtection protection) {}

    /**
     * The usage octet, cipher and mode IDs, and optional string-to-key parameters of one packet.
     */
    record OpenPgpProtection(int usage, int cipher, int aead, @Nullable Specifier s2k) {}

    private static boolean hasPacketHeader(@Nonnull FileContent file) {
        // Both OpenPGP packet header formats set the high bit of the first octet.
        byte[] bytes = file.bytes();
        return bytes.length > 0 && bytes[0] < 0;
    }

    private static boolean hasArmor(@Nonnull FileContent file) {
        return file.text().orElse("").contains("-----BEGIN PGP ");
    }

    static void parse(@Nonnull FileContent file, @Nonnull ArmoredMaterialContext context) {
        // Only a successfully decoded binary stream can claim the whole input.
        var limits = new OpenPgpSignatureDecoder.Limits();
        if (hasPacketHeader(file)) {
            var location = FindingLocation.wholeFile();
            var source = file.location(location);
            var keys = readKeyRings(file.bytes(), source);
            if (!keys.isEmpty()) {
                keys.forEach(key -> context.addOpenPgpKey(key, location));
                return;
            }
            var signatures = OpenPgpSignatureDecoder.decode(file.bytes(), source, limits);
            if (!signatures.isEmpty()) {
                signatures.forEach(signature -> context.addOpenPgpSignature(signature, location));
                return;
            }
        }

        // A high first bit can also be the start of UTF-8 text containing armor.
        if (hasArmor(file)) {
            parseArmoredBlocks(file, context, limits);
        }
    }

    private static void parseArmoredBlocks(
            @Nonnull FileContent file,
            @Nonnull ArmoredMaterialContext context,
            @Nonnull OpenPgpSignatureDecoder.Limits limits) {
        // Clear-signed text has a separate PGP SIGNATURE block. Only that block claims lines.
        for (var block : context.armoredBlocks()) {
            var location = block.location();
            switch (block.label()) {
                case "PGP PUBLIC KEY BLOCK", "PGP PRIVATE KEY BLOCK" -> {
                    var keys =
                            readKeyRings(
                                    block.text().getBytes(StandardCharsets.UTF_8),
                                    file.location(location));
                    keys.forEach(key -> context.addOpenPgpKey(key, location));
                }
                case "PGP SIGNATURE", "PGP MESSAGE" -> {
                    var signatures =
                            OpenPgpSignatureDecoder.decode(
                                    block.text().getBytes(StandardCharsets.UTF_8),
                                    file.location(location),
                                    limits);
                    signatures.forEach(
                            signature -> context.addOpenPgpSignature(signature, location));
                }
            }
        }
    }

    @Nonnull
    private static List<ObservedOpenPgpKey> readKeyRings(
            @Nonnull byte[] bytes, @Nonnull DetectionLocation source) {
        // Binary and armored inputs share the same packet reader.
        try (var input = PGPUtil.getDecoderStream(new ByteArrayInputStream(bytes))) {
            var packets = readKeyPackets(BCPGInputStream.wrap(input));

            // Map the entire stream before reporting any key at this location.
            var keys = new ArrayList<ObservedOpenPgpKey>(packets.size());
            for (var packet : packets) {
                keys.add(OpenPgpKeyMapper.map(packet, source));
            }
            return keys;
        } catch (IOException | PGPException | RuntimeException unreadable) {
            return List.of();
        }
    }

    @Nonnull
    private static List<OpenPgpKey> readKeyPackets(@Nonnull BCPGInputStream packets)
            throws IOException, PGPException {
        // Each ring consumes one primary key and its subkeys. A stream can contain several rings.
        var keys = new ArrayList<OpenPgpKey>();
        var fingerprints = new BcKeyFingerprintCalculator();
        int tag;
        while ((tag = packets.skipMarkerAndPaddingPackets()) != -1) {
            if (tag == PacketTags.SECRET_KEY) {
                readSecretKeyRing(new PGPSecretKeyRing(packets, fingerprints), keys);
            } else if (tag == PacketTags.PUBLIC_KEY) {
                readPublicKeyRing(new PGPPublicKeyRing(packets, fingerprints), keys);
            } else {
                // A stream containing unrelated packets cannot claim the input.
                return List.of();
            }
        }
        return keys;
    }

    private static void readSecretKeyRing(
            @Nonnull PGPSecretKeyRing ring, @Nonnull List<OpenPgpKey> keys) {
        // An offline primary key can leave just its public half in the export.
        for (PGPSecretKey key : ring) {
            addKey(keys, key.getPublicKey(), key.isPrivateKeyEmpty() ? null : key);
        }

        // A secret ring can also contain public subkeys without secret packets.
        ring.getExtraPublicKeys().forEachRemaining(key -> addKey(keys, key, null));
    }

    private static void readPublicKeyRing(
            @Nonnull PGPPublicKeyRing ring, @Nonnull List<OpenPgpKey> keys) {
        for (PGPPublicKey key : ring) {
            addKey(keys, key, null);
        }
    }

    // Initialize the provider only when a key packet has been parsed, not for every binary file.
    private static final class Converter {
        @Nonnull
        private static final JcaPGPKeyConverter INSTANCE =
                new JcaPGPKeyConverter().setProvider(new BouncyCastleProvider());
    }

    private static void addKey(
            @Nonnull List<OpenPgpKey> keys,
            @Nonnull PGPPublicKey key,
            @Nullable PGPSecretKey secret) {
        try {
            var publicKey = Converter.INSTANCE.getPublicKey(key);
            keys.add(
                    new OpenPgpKey(
                            SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()),
                            HEX.toHexDigits(key.getKeyID()),
                            HEX.formatHex(key.getFingerprint()),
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
