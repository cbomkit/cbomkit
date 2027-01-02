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

import com.ibm.mapper.mapper.jca.JcaMessageDigestMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Sha256Fingerprint;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;

/**
 * Describes one container image signature from what its envelope declares. No payload, digest value
 * or signature bytes are retained.
 */
public final class ImageSignatureMapper {
    @Nonnull private static final JcaMessageDigestMapper DIGESTS = new JcaMessageDigestMapper();

    private ImageSignatureMapper() {}

    /** The signature schemes an envelope can name. */
    public enum Scheme {
        RSASSA_PSS,
        ECDSA
    }

    /**
     * @param signatureBytes groups copies of the same signature. Only their hash is kept.
     * @param scheme the declared scheme, or {@code null} when the envelope names none
     * @param unknownScheme the declared name of a scheme outside {@link Scheme}
     * @param hash the declared signature hash, such as {@code SHA-256}, or {@code null}
     */
    @Nonnull
    public static SignatureMaterial signature(
            @Nonnull byte[] signatureBytes,
            @Nonnull String format,
            @Nonnull DetectionLocation source,
            @Nullable Scheme scheme,
            @Nullable String unknownScheme,
            @Nullable String hash) {
        String identity = Sha256Fingerprint.of(signatureBytes).hex();
        var location = source.withAdditionalContext(format + " image signature");
        var builder = SignatureMaterial.builder(location).identity(identity).format(format);

        // A scheme and its hash share the signature's evidence.
        @Nullable Algorithm algorithm = null;
        if (scheme != null) {
            algorithm = scheme == Scheme.ECDSA ? new ECDSA(location) : new RSAssaPSS(location);
        } else if (unknownScheme != null) {
            algorithm = new Algorithm(unknownScheme, Signature.class, location);
        }
        if (algorithm != null) {
            if (hash != null) {
                algorithm.put(digestAlgorithm(hash, location));
            }
            builder.algorithm(algorithm);
        }
        var signature = builder.build();

        // Report a hash only when the envelope declares it.
        if (hash != null) {
            var digestLocation = source.withAdditionalContext(format + " signature digest");
            signature.addDigest(
                    DigestMaterial.builder(digestLocation)
                            .identity(identity)
                            .format(format)
                            .algorithm(digestAlgorithm(hash, digestLocation))
                            .build());
        }
        return signature;
    }

    /** Link the certificate the envelope carries for its signer. */
    public static void link(
            @Nonnull SignatureMaterial signature, @Nonnull ObservedCertificate certificate) {
        signature.addSigner(certificate.node());
        var key = certificate.node().getSubjectPublicKey().orElse(null);
        var algorithm = signature.getAlgorithm().orElse(null);
        if (key != null && algorithm instanceof Algorithm declared) {
            SignatureAlgorithmMapper.useSigningKey(declared, key);
        }
    }

    @Nonnull
    private static Algorithm digestAlgorithm(
            @Nonnull String name, @Nonnull DetectionLocation location) {
        return DIGESTS.parse(name, location)
                .filter(Algorithm.class::isInstance)
                .map(Algorithm.class::cast)
                .orElseGet(() -> new Algorithm(name, MessageDigest.class, location));
    }
}
