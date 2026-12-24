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

import com.ibm.mapper.mapper.openpgp.OpenPgpCipherMapper;
import com.ibm.mapper.mapper.openpgp.OpenPgpPublicKeyMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import org.bouncycastle.asn1.ASN1Encoding;
import org.pqca.scan.file.detect.openpgp.OpenPgpParser.OpenPgpKey;
import org.pqca.scan.file.detect.openpgp.OpenPgpParser.OpenPgpProtection;
import org.pqca.scan.file.material.Asn1AlgorithmMapper;
import org.pqca.scan.file.material.KeyMapper;
import org.pqca.scan.file.material.ObservedOpenPgpKey;

/** Resolves the packet's algorithm, role and protection together. */
final class OpenPgpKeyMapper {
    @Nonnull private static final OpenPgpPublicKeyMapper OPENPGP = new OpenPgpPublicKeyMapper();
    @Nonnull private static final OpenPgpCipherMapper CIPHERS = new OpenPgpCipherMapper();

    private OpenPgpKeyMapper() {}

    @Nonnull
    static ObservedOpenPgpKey map(@Nonnull OpenPgpKey packet, @Nonnull DetectionLocation location)
            throws IOException {
        // Refine the public key algorithm with the usage encoded in the OpenPGP packet.
        @Nullable IAlgorithm algorithm =
                Asn1AlgorithmMapper.keyAlgorithm(packet.info().getAlgorithm(), location)
                        .orElse(null);
        if (algorithm instanceof Algorithm decoded) {
            algorithm = OPENPGP.resolve(packet.algorithmTag(), decoded);
        }

        // Only secret packets can carry key protection metadata.
        Key key;
        if (packet.secret()) {
            key =
                    new PrivateKey(
                            location,
                            "OpenPGP",
                            algorithm,
                            securedBy(packet.protection(), location));
        } else {
            key =
                    new PublicKey(
                            location, "DER", algorithm, packet.info().getEncoded(ASN1Encoding.DER));
        }

        if (packet.bits() > 0) {
            key.put(new KeyLength(packet.bits(), location));
        }

        return new ObservedOpenPgpKey(key, packet.keyId(), packet.fingerprint());
    }

    @Nullable private static SecuredBy securedBy(
            @Nullable OpenPgpProtection pgp, @Nonnull DetectionLocation location) {
        if (pgp == null) {
            return null;
        }

        // Keep the numeric identifier when the cipher has no known mapping.
        String name = "OpenPGP-cipher-" + pgp.cipher();
        return CIPHERS.parseProtection(pgp.usage(), pgp.cipher(), pgp.aead(), pgp.s2k(), location)
                .orElseGet(() -> new SecuredBy(KeyMapper.unmappedProtection(name, location)));
    }
}
