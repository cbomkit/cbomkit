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
package org.pqca.scan.file.detect.der;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.math.BigInteger;
import java.util.Arrays;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.RSAPrivateKey;
import org.bouncycastle.asn1.sec.ECPrivateKey;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;

/** Reads key containers and wraps standalone PKCS#1 and SEC1 keys as SPKI or PKCS#8. */
final class DerKeys {
    private DerKeys() {}

    @Nullable static ASN1Object read(@Nonnull ASN1Sequence sequence, @Nonnull byte[] bytes)
            throws IOException {
        // Every supported key has at least two fields.
        if (sequence.size() < 2) {
            return null;
        }

        // SPKI and encrypted PKCS#8 both start with an algorithm identifier.
        ASN1Encodable first = sequence.getObjectAt(0);
        ASN1Encodable second = sequence.getObjectAt(1);
        if (sequence.size() == 2 && first instanceof ASN1Sequence) {
            if (second instanceof ASN1BitString) {
                return SubjectPublicKeyInfo.getInstance(sequence);
            }

            // Other structures pair an identifier with an octet string, e.g. DigestInfo.
            if (second instanceof ASN1OctetString) {
                var info = EncryptedPrivateKeyInfo.getInstance(sequence);
                return isKeyEncryption(info) ? info : null;
            }
        }

        // Private key containers and traditional keys start with an integer.
        if (!(first instanceof ASN1Integer number)) {
            return null;
        }
        if (sequence.size() >= 3
                && second instanceof ASN1Sequence
                && sequence.getObjectAt(2) instanceof ASN1OctetString) {
            return PrivateKeyInfo.getInstance(sequence);
        }

        // Traditional keys lack an algorithm identifier or PEM label. Require canonical DER.
        if (!Arrays.equals(bytes, sequence.getEncoded(ASN1Encoding.DER))) {
            return null;
        }

        // PKCS#1 starts with two integers; SEC1 starts with version one and an octet string.
        if (second instanceof ASN1Integer exponent) {
            return switch (sequence.size()) {
                case 2 -> rsaPublicKey(number.getValue(), exponent.getValue());
                case 9, 10 -> rsaPrivateKey(sequence);
                default -> null;
            };
        }

        if (number.hasValue(1) && second instanceof ASN1OctetString && sequence.size() >= 3) {
            return ecPrivateKey(ECPrivateKey.getInstance(sequence));
        }

        return null;
    }

    private static boolean isKeyEncryption(@Nonnull EncryptedPrivateKeyInfo info) {
        // PKCS#5 password-based schemes and the PKCS#12 PBE schemes.
        String scheme = info.getEncryptionAlgorithm().getAlgorithm().getId();
        return scheme.startsWith("1.2.840.113549.1.5.")
                || scheme.startsWith("1.2.840.113549.1.12.1.");
    }

    @Nullable private static SubjectPublicKeyInfo rsaPublicKey(
            @Nonnull BigInteger modulus, @Nonnull BigInteger exponent) throws IOException {
        // DSA/ECDSA signatures are also pairs of integers. Require a key-sized modulus and
        // a short exponent, then let Bouncy Castle reject e.g. a DH prime and generator.
        if (modulus.bitLength() < 512
                || exponent.bitLength() > 256
                || exponent.compareTo(BigInteger.ONE) <= 0) {
            return null;
        }

        // Use the same public key representation as an SPKI input.
        var key = new RSAKeyParameters(false, modulus, exponent);
        return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(key);
    }

    @Nullable private static PrivateKeyInfo rsaPrivateKey(@Nonnull ASN1Sequence sequence) throws IOException {
        // Validate the required RSA fields before wrapping the key as PKCS#8.
        RSAPrivateKey key = RSAPrivateKey.getInstance(sequence);
        if (key.getModulus().bitLength() < 512
                || !key.getModulus().testBit(0)
                || !key.getPublicExponent().testBit(0)
                || key.getPublicExponent().compareTo(BigInteger.ONE) <= 0
                || key.getPublicExponent().compareTo(key.getModulus()) >= 0
                || hasInvalidInteger(sequence, 1, 9)
                || !validOtherPrimes(sequence, key.getVersion())) {
            return null;
        }

        // PKCS#8 identifies an RSA key with the rsaEncryption OID and NULL parameters.
        var rsa = new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE);
        return new PrivateKeyInfo(rsa, key);
    }

    /** RFC 8017: only the multi-prime version has a nonempty list of extra CRT triples. */
    private static boolean validOtherPrimes(
            @Nonnull ASN1Sequence sequence, @Nonnull BigInteger version) {
        // Two-prime keys use version zero and have no extra prime information.
        if (sequence.size() == 9) {
            return version.equals(BigInteger.ZERO);
        }

        // Multi-prime keys require a nonempty sequence of additional prime records.
        ASN1Sequence others = ASN1Sequence.getInstance(sequence.getObjectAt(9));
        if (!version.equals(BigInteger.ONE) || others.size() == 0) {
            return false;
        }

        // Each record contains a prime, an exponent and a coefficient.
        for (var entry : others) {
            if (!(entry instanceof ASN1Sequence triple)
                    || triple.size() != 3
                    || hasInvalidInteger(triple, 0, 3)) {
                return false;
            }
        }

        return true;
    }

    private static boolean hasInvalidInteger(@Nonnull ASN1Sequence sequence, int from, int to) {
        for (int i = from; i < to; i++) {
            if (!(sequence.getObjectAt(i) instanceof ASN1Integer value)
                    || value.isNegative()
                    || value.hasValue(0)) {
                return true;
            }
        }

        return false;
    }

    @Nullable private static PrivateKeyInfo ecPrivateKey(@Nonnull ECPrivateKey key) throws IOException {
        // A version and an octet string alone are ambiguous. A standalone RFC 5915 key
        // carries its own curve in [0]; the public point in [1] is optional.
        var parameters = key.getParametersObject();
        @Nullable X9ECParameters curve =
                switch (parameters) {
                    case ASN1ObjectIdentifier oid -> ECNamedCurveTable.getByOID(oid);
                    case ASN1Sequence explicit when explicit.size() == 5 || explicit.size() == 6 ->
                            X9ECParameters.getInstance(explicit);
                    case null, default -> null;
                };
        if (curve == null
                || key.getPrivateKey().getOctetsLength() != (curve.getN().bitLength() + 7) / 8) {
            return null;
        }

        // Reject out-of-range scalars and an optional public point at infinity.
        BigInteger scalar = key.getKey();
        if (scalar.signum() == 0 || scalar.compareTo(curve.getN()) >= 0) {
            return null;
        }
        @Nullable ASN1BitString point = key.getPublicKey();
        if (point != null && curve.getCurve().decodePoint(point.getOctets()).isInfinity()) {
            return null;
        }

        // Retain the original named or explicit parameters in the PKCS#8 header.
        var ec = new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, parameters);
        return new PrivateKeyInfo(ec, key);
    }
}
