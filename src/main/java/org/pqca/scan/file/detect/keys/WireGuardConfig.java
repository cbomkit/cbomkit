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
package org.pqca.scan.file.detect.keys;

import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.keys.DecodedMaterial.DecodedPrivateKey;
import org.pqca.scan.file.detect.keys.DecodedMaterial.DecodedPublicKey;
import org.pqca.scan.file.detect.keys.DecodedMaterial.DecodedSecretKey;
import org.pqca.scan.file.detect.keys.EncodedObject.Encoding;

/**
 * Finds and decodes the keys of a WireGuard configuration.
 *
 * <p>The keys are bare base64, so only their section and property identify them. Lines are read
 * like <a href="https://git.zx2c4.com/wireguard-tools/tree/src/config.c">{@code wg}</a> reads them:
 * names ignore case, {@code #} starts a comment and whitespace has no meaning.
 */
final class WireGuardConfig {
    private static final String FORMAT = "WireGuard";
    private static final int KEY_BYTES = 32;

    @Nonnull private static final Pattern WHITESPACE = Pattern.compile("\\s+");

    @Nonnull
    private static final AlgorithmIdentifier X25519 =
            new AlgorithmIdentifier(EdECObjectIdentifiers.id_X25519);

    private WireGuardConfig() {}

    /** The values of the key properties, or nothing if the file has any other section. */
    @Nonnull
    static List<EncodedObject> keys(@Nonnull FileContent file, @Nonnull List<String> lines) {
        List<EncodedObject> keys = new ArrayList<>();
        @Nullable String section = null;
        for (int index = 0; index < lines.size(); index++) {
            String line = withoutCommentAndWhitespace(lines.get(index));
            if (line.isEmpty()) {
                continue;
            }

            if (line.equalsIgnoreCase("[Interface]") || line.equalsIgnoreCase("[Peer]")) {
                section = line.toLowerCase(Locale.ROOT);
                continue;
            }

            // Other INI files use these section names too. Most files stop at their first line.
            if (section == null || line.startsWith("[")) {
                return List.of();
            }

            int equals = line.indexOf('=');
            if (equals < 0) {
                continue;
            }
            String property = section + line.substring(0, equals).toLowerCase(Locale.ROOT);
            if (isKey(property)) {
                DetectionLocation location = file.location(index + 1);
                byte[] value = line.substring(equals + 1).getBytes(StandardCharsets.UTF_8);
                keys.add(
                        new EncodedObject(
                                Encoding.WIREGUARD, property, value, location, index + 1));
            }
        }

        return keys;
    }

    @Nonnull
    private static String withoutCommentAndWhitespace(@Nonnull String line) {
        int comment = line.indexOf('#');
        return WHITESPACE.matcher(comment < 0 ? line : line.substring(0, comment)).replaceAll("");
    }

    private static boolean isKey(@Nonnull String property) {
        return switch (property) {
            case "[interface]privatekey", "[peer]publickey", "[peer]presharedkey" -> true;
            default -> false;
        };
    }

    @Nonnull
    static List<DecodedMaterial> decode(@Nonnull EncodedObject object) throws IOException {
        byte[] key = decodeKey(new String(object.body(), StandardCharsets.UTF_8));
        return switch (object.label()) {
            case "[interface]privatekey" ->
                    List.of(
                            new DecodedPrivateKey(
                                    new PrivateKeyInfo(X25519, new DEROctetString(key)), FORMAT));
            case "[peer]publickey" ->
                    List.of(
                            new DecodedPublicKey(
                                    new SubjectPublicKeyInfo(X25519, key), "WireGuard peer"));
            // WireGuard mixes this symmetric key into the X25519 handshake.
            case "[peer]presharedkey" -> List.of(new DecodedSecretKey(FORMAT, key.length * 8));
            default -> List.of();
        };
    }

    @Nonnull
    private static byte[] decodeKey(@Nonnull String base64) throws IOException {
        // Java accepts missing padding and stray trailing bits. wg rejects both.
        byte[] key = Base64.getDecoder().decode(base64);
        if (key.length != KEY_BYTES || !Base64.getEncoder().encodeToString(key).equals(base64)) {
            throw new IOException("Not a WireGuard key");
        }

        return key;
    }
}
