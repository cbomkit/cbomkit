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
package org.pqca.scan.file.detect.certificate;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.security.Provider;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.CertException;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.pqca.scan.file.detect.mapping.AlgorithmIdentifiers;

/** Decode the signature first, then supply signing-key parameters after verification. */
final class CertificateSignature {
    // The JDK's EC provider accepts named curves but rejects explicit curve parameters.
    @Nonnull private static final Provider BC = new BouncyCastleProvider();

    private CertificateSignature() {}

    @Nullable static Algorithm algorithm(
            @Nonnull X509CertificateHolder holder, @Nonnull DetectionLocation location) {
        @Nullable Algorithm signature =
                AlgorithmIdentifiers.signatureAlgorithm(holder.getSignatureAlgorithm(), location)
                        .orElse(null);

        if (signature instanceof RSA || signature instanceof RSAssaPSS) {
            // RFC 8017: a PKCS#1 v1.5 or PSS signature is the size of the issuer's modulus
            // rounded up to a whole octet.
            int bytes = holder.getSignature().length;
            if (bytes > 0) {
                signature.put(new KeyLength(bytes * Byte.SIZE, location));
            }
        }

        return signature;
    }

    static void useSigningKey(@Nonnull Algorithm signature, @Nonnull PublicKey key) {
        if (signature instanceof ECDSA) {
            key.hasChildOfType(PublicKeyEncryption.class)
                    .flatMap(algorithm -> algorithm.hasChildOfType(EllipticCurve.class))
                    .ifPresent(signature::put);
        } else if (signature instanceof RSA
                || signature instanceof RSAssaPSS
                || signature instanceof DSA) {
            key.hasChildOfType(KeyLength.class).ifPresent(signature::put);
        }
    }

    static boolean verifies(
            @Nonnull X509CertificateHolder holder, @Nonnull SubjectPublicKeyInfo key) {
        try {
            var verifier = new JcaContentVerifierProviderBuilder().setProvider(BC);
            return holder.isSignatureValid(verifier.build(key));
        } catch (CertException | OperatorCreationException | RuntimeException unverifiable) {
            return false;
        }
    }
}
