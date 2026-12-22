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

import com.ibm.mapper.mapper.openpgp.OpenPgpS2kMapper.Specifier;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.Comparator;
import java.util.List;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;

/** A key or certificate decoded from an {@link EncodedObject}, before it is mapped to nodes. */
sealed interface DecodedMaterial {
    /**
     * An X.509 certificate in its file encoding, {@code PEM} or {@code DER}.
     *
     * @param trust the settings of an OpenSSL {@code TRUSTED CERTIFICATE} block, or {@code null}
     */
    record DecodedCertificate(
            @Nonnull X509CertificateHolder holder,
            @Nonnull String format,
            @Nullable OpenSslTrust trust)
            implements DecodedMaterial {
        DecodedCertificate(@Nonnull X509CertificateHolder holder, @Nonnull String format) {
            this(holder, format, null);
        }
    }

    /**
     * The purposes an OpenSSL {@code X509_AUX} structure explicitly trusts or rejects, in file
     * order. A {@code null} list is absent. An empty list is present but names no purpose.
     *
     * @param readable whether the structure could be decoded. Unreadable settings have no lists.
     */
    record OpenSslTrust(
            boolean readable,
            @Nullable List<ASN1ObjectIdentifier> trusted,
            @Nullable List<ASN1ObjectIdentifier> rejected) {
        @Nonnull static final OpenSslTrust UNREADABLE = new OpenSslTrust(false, null, null);

        // OpenSSL tests membership, so neither the order nor repetition of a purpose matters.
        @Nonnull
        private static final Comparator<ASN1ObjectIdentifier> OID_ORDER =
                (a, b) -> {
                    // Compare decimal arcs by length first to avoid integer overflow.
                    String[] x = a.getId().split("\\.");
                    String[] y = b.getId().split("\\.");
                    for (int i = 0; i < Math.min(x.length, y.length); i++) {
                        int order = Integer.compare(x[i].length(), y[i].length());
                        if (order == 0) {
                            order = x[i].compareTo(y[i]);
                        }
                        if (order != 0) {
                            return order;
                        }
                    }

                    // A shared prefix sorts before its descendants.
                    return Integer.compare(x.length, y.length);
                };

        @Nonnull
        static OpenSslTrust of(
                @Nullable List<ASN1ObjectIdentifier> trusted,
                @Nullable List<ASN1ObjectIdentifier> rejected) {
            return new OpenSslTrust(true, trusted, rejected);
        }

        /** The distinct purposes of a list, in OID order. */
        @Nonnull
        static ASN1ObjectIdentifier[] sorted(@Nonnull List<ASN1ObjectIdentifier> purposes) {
            return purposes.stream()
                    .distinct()
                    .sorted(OID_ORDER)
                    .toArray(ASN1ObjectIdentifier[]::new);
        }
    }

    /** A public key. Its value is always reported as the DER {@code SubjectPublicKeyInfo}. */
    record DecodedPublicKey(@Nonnull SubjectPublicKeyInfo info, @Nullable String role)
            implements DecodedMaterial {
        DecodedPublicKey(@Nonnull SubjectPublicKeyInfo info) {
            this(info, null);
        }
    }

    /** An unencrypted PKCS#8 or traditional private key. Its bytes are never reported. */
    record DecodedPrivateKey(@Nonnull PrivateKeyInfo info, @Nonnull String format)
            implements DecodedMaterial {}

    /** A symmetric key stored in clear, with its size in bits. Its bytes are never reported. */
    record DecodedSecretKey(@Nonnull String format, int bits) implements DecodedMaterial {}

    /**
     * A private key inside an encrypted envelope, which hides the key algorithm.
     *
     * @param keyType the key type a legacy PEM label names, e.g. {@code RSA}, or {@code null}
     * @param protection how the envelope encrypts the key
     */
    record EncryptedPrivateKey(
            @Nonnull String format, @Nullable String keyType, @Nonnull Protection protection)
            implements DecodedMaterial {}

    /**
     * An OpenSSH private key. The container stores the public key in clear, even when the private
     * part is encrypted, so the key algorithm is known either way.
     *
     * @param protection the container's cipher and KDF, or {@code null} if it is not encrypted
     */
    record OpenSshPrivateKey(
            @Nullable SubjectPublicKeyInfo publicKey, @Nullable OpenSshCipher protection)
            implements DecodedMaterial {}

    /** A primary key or subkey. Only the public part and packet metadata leave the decoder. */
    record OpenPgpKey(
            @Nonnull SubjectPublicKeyInfo info,
            int algorithmTag,
            int bits,
            boolean secret,
            @Nullable OpenPgpProtection protection)
            implements DecodedMaterial {}

    /** How an envelope encrypts a private key, as its encoding names it. */
    sealed interface Protection {}

    /** The encryption scheme of a PKCS#8 {@code EncryptedPrivateKeyInfo}, with its parameters. */
    record Pkcs8Scheme(@Nonnull AlgorithmIdentifier scheme) implements Protection {}

    /**
     * The OpenSSL cipher name of a legacy PEM {@code DEK-Info} header, e.g. {@code AES-256-CBC}.
     */
    record PemCipher(@Nonnull String cipher) implements Protection {}

    /** The OpenSSH cipher and KDF names, plus the unsigned bcrypt round count when available. */
    record OpenSshCipher(@Nonnull String cipher, @Nonnull String kdf, @Nullable Long rounds)
            implements Protection {}

    /**
     * The usage octet, cipher and mode IDs, and optional string-to-key parameters of one packet.
     */
    record OpenPgpProtection(int usage, int cipher, int aead, @Nullable Specifier s2k)
            implements Protection {}
}
