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
package org.pqca.detect.keys;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;

import org.bouncycastle.cert.CertException;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.pqca.detect.mapping.AlgorithmIdentifiers;

import java.security.Provider;
import java.util.Optional;

/** What a certificate alone tells us about its issuer's signing key. */
final class CertificateSignature {
    // The JDK's EC provider accepts named curves but rejects explicit curve parameters.
    @Nonnull private static final Provider BC = new BouncyCastleProvider();

    private CertificateSignature() {}

    @Nullable
    static Algorithm algorithm(@Nonnull X509CertificateHolder holder, @Nonnull PublicKey subject) {
        var location = subject.getDetectionContext();
        @Nullable
        Algorithm signature =
                AlgorithmIdentifiers.signatureAlgorithm(holder.getSignatureAlgorithm(), location)
                        .orElse(null);
        boolean rsa = signature instanceof RSA || signature instanceof RSAssaPSS;
        Optional<INode> parameter;
        if (signature instanceof ECDSA) {
            parameter =
                    subject.hasChildOfType(PublicKeyEncryption.class)
                            .flatMap(algorithm -> algorithm.hasChildOfType(EllipticCurve.class));
        } else if (rsa || signature instanceof DSA) {
            parameter = subject.hasChildOfType(KeyLength.class);
        } else {
            return signature;
        }

        if (parameter.isPresent() && selfSigned(holder)) {
            signature.put(parameter.get());
        } else if (rsa) {
            // RFC 8017: a PKCS#1 v1.5 or PSS signature is the size of the issuer's modulus
            // rounded up to a whole octet.
            int bytes = holder.getSignature().length;
            if (bytes > 0) {
                signature.put(new KeyLength(bytes * Byte.SIZE, location));
            }
        }
        return signature;
    }

    /** A matching issuer name alone also occurs during key rollover. */
    private static boolean selfSigned(@Nonnull X509CertificateHolder holder) {
        if (!holder.getSubject().equals(holder.getIssuer())) {
            return false;
        }
        try {
            var verifier = new JcaContentVerifierProviderBuilder().setProvider(BC);
            return holder.isSignatureValid(verifier.build(holder.getSubjectPublicKeyInfo()));
        } catch (CertException | OperatorCreationException | RuntimeException unverifiable) {
            return false;
        }
    }
}
