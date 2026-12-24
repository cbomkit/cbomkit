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
package org.pqca.scan.file.material;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import org.bouncycastle.cert.X509CertificateHolder;

/** Maps certificate signatures and fills in signature parameters from matched signing keys. */
final class SignatureAlgorithmMapper {
    private SignatureAlgorithmMapper() {}

    @Nullable static Algorithm certificateAlgorithm(
            @Nonnull X509CertificateHolder holder, @Nonnull DetectionLocation location) {
        // The certificate identifies the signature scheme before its issuer is known.
        @Nullable Algorithm signature =
                Asn1AlgorithmMapper.signatureAlgorithm(holder.getSignatureAlgorithm(), location)
                        .orElse(null);

        // RFC 8017: the signature is the size of the issuer's modulus rounded up to whole octets.
        if (isRsa(signature)) {
            int bytes = holder.getSignature().length;
            if (bytes > 0) {
                signature.put(new KeyLength(bytes * Byte.SIZE, location));
            }
        }

        return signature;
    }

    static void useSigningKey(@Nonnull Algorithm signature, @Nonnull Key key) {
        // A matching identifier alone does not establish that the key fits the declared scheme.
        for (var child : key.getChildren().values()) {
            // Certificates carry generic EC keys. OpenPGP distinguishes ECDSA from ECDH.
            if (signature instanceof ECDSA
                    && (child.is(PublicKeyEncryption.class) || child instanceof ECDSA)) {
                child.hasChildOfType(EllipticCurve.class).ifPresent(signature::put);
            } else if ((isRsa(signature) && isRsa(child))
                    || (signature instanceof DSA && child instanceof DSA)) {
                key.hasChildOfType(KeyLength.class).ifPresent(signature::put);
            }
        }
    }

    private static boolean isRsa(@Nullable INode algorithm) {
        return algorithm instanceof RSA || algorithm instanceof RSAssaPSS;
    }
}
