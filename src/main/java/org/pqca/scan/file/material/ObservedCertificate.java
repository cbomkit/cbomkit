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

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.security.Provider;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.CertException;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;

/** One certificate discovery and whether its keystore entry explicitly declares trust. */
public record ObservedCertificate(
        @Nonnull Certificate node, @Nonnull X509CertificateHolder holder, boolean trustedEntry) {
    // The JDK's EC provider accepts named curves but rejects explicit curve parameters.
    @Nonnull private static final Provider BC = new BouncyCastleProvider();

    @Nonnull
    public static ObservedCertificate from(
            @Nonnull X509CertificateHolder holder,
            @Nonnull String format,
            @Nonnull DetectionLocation location)
            throws IOException {
        return from(holder, format, location, null);
    }

    /** OpenSSL purposes affect the component identity independently of keystore trust. */
    @Nonnull
    public static ObservedCertificate from(
            @Nonnull X509CertificateHolder holder,
            @Nonnull String format,
            @Nonnull DetectionLocation location,
            @Nullable OpenSslTrustSettings trust)
            throws IOException {
        var node = CertificateMapper.certificate(holder, format, location, trust);
        return new ObservedCertificate(node, holder, false);
    }

    /** Only an explicit trusted certificate entry declares trust in a keystore. */
    @Nonnull
    public static ObservedCertificate fromKeyStore(
            @Nonnull X509CertificateHolder holder,
            @Nonnull DetectionLocation location,
            boolean trustedEntry)
            throws IOException {
        var node = CertificateMapper.certificate(holder, "DER", location);
        return new ObservedCertificate(node, holder, trustedEntry);
    }

    /** Map every certificate before the detector claims the bundle's location. */
    @Nonnull
    public static List<ObservedCertificate> bundle(
            @Nonnull List<X509CertificateHolder> holders,
            @Nonnull String format,
            @Nonnull DetectionLocation location)
            throws IOException {
        var certificates = new ArrayList<ObservedCertificate>(holders.size());
        for (var holder : holders) {
            certificates.add(from(holder, format, location));
        }
        return certificates;
    }

    /** Copies with different OpenSSL trust settings have distinct component identities. */
    @Nonnull
    public String identity() {
        return node.getIdentity().orElseThrow();
    }

    public boolean verifiesWith(@Nonnull SubjectPublicKeyInfo issuerKey) {
        try {
            var verifier = new JcaContentVerifierProviderBuilder().setProvider(BC);
            return holder.isSignatureValid(verifier.build(issuerKey));
        } catch (CertException | OperatorCreationException | RuntimeException unverifiable) {
            return false;
        }
    }

    public void useSigningKey(@Nonnull PublicKey key) {
        node.getSignatureAlgorithm()
                .ifPresent(signature -> CertificateSignatureMapper.useSigningKey(signature, key));
    }
}
