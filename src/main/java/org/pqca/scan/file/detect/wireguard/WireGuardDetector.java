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
package org.pqca.scan.file.detect.wireguard;

import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.HashSet;
import java.util.Set;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.pqca.scan.file.detect.Detector;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.KeyContext;
import org.pqca.scan.file.detect.wireguard.WireGuardParser.Property;
import org.pqca.scan.file.detect.wireguard.WireGuardParser.Role;
import org.pqca.scan.file.material.Asn1AlgorithmMapper;
import org.pqca.scan.file.material.KeyMapper;

/** Reports WireGuard interface and peer keys at their individual assignments. */
public final class WireGuardDetector implements Detector<KeyContext> {
    private static final String FORMAT = "WireGuard";

    @Nonnull
    private static final AlgorithmIdentifier X25519 =
            new AlgorithmIdentifier(EdECObjectIdentifiers.id_X25519);

    @Override
    public void detect(@Nonnull FileContent file, @Nonnull KeyContext context) throws IOException {
        // A peer can repeat a private or preshared value declared later in the configuration.
        var keys = WireGuardParser.keys(file.text().orElse(""));
        if (keys.isEmpty()) {
            return;
        }
        Set<ByteBuffer> secrets = new HashSet<>();
        for (var key : keys) {
            if (key.role() != Role.PUBLIC) {
                secrets.add(ByteBuffer.wrap(key.bytes()));
            }
        }

        // Keep the original order and limit credential suppression to the key value itself.
        for (var key : keys) {
            var location = file.span(key.start(), key.end());
            context.addKey(map(key, file.location(location), secrets), location);
        }
    }

    @Nonnull
    private static Key map(
            @Nonnull Property key,
            @Nonnull DetectionLocation source,
            @Nonnull Set<ByteBuffer> secrets)
            throws IOException {
        // The symmetric preshared key has no X25519 dependency.
        if (key.role() == Role.PRESHARED) {
            return KeyMapper.secretKey(FORMAT, key.bytes().length * 8, null, source);
        }
        if (key.role() == Role.PRIVATE) {
            return new PrivateKey(
                    source, FORMAT, Asn1AlgorithmMapper.keyAlgorithm(X25519, source).orElse(null));
        }

        // Never create a public value or fingerprint from bytes also used as a secret.
        var peer = source.withAdditionalContext("WireGuard peer");
        if (secrets.contains(ByteBuffer.wrap(key.bytes()))) {
            return new PublicKey(
                    peer, FORMAT, Asn1AlgorithmMapper.keyAlgorithm(X25519, peer).orElse(null));
        }
        return KeyMapper.publicKey(new SubjectPublicKeyInfo(X25519, key.bytes()), peer);
    }
}
