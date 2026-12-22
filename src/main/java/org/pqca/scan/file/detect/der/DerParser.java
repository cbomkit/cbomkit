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

import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.RSAPrivateKey;
import org.bouncycastle.asn1.sec.ECPrivateKey;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.pqca.scan.file.detect.FindingLocation;
import org.pqca.scan.file.detect.MaterialContext;
import org.pqca.scan.file.detect.certificate.CertificateMapper;
import org.pqca.scan.file.detect.certificate.ObservedCertificate;
import org.pqca.scan.file.detect.mapping.KeyMapper;
import org.pqca.scan.file.detect.parsing.Pkcs7;

/** Recognizes a complete ASN.1 object by its structure before reading key or certificate fields. */
final class DerParser {
    private DerParser() {}

    static void parse(
            @Nonnull byte[] bytes,
            @Nonnull DetectionLocation source,
            @Nonnull MaterialContext context) {
        // A plausible ASN.1 header alone cannot establish whole-file coverage.
        @Nullable Key key = null;
        List<ObservedCertificate> certificates = List.of();
        try {
            if (!(ASN1Primitive.fromByteArray(bytes) instanceof ASN1Sequence sequence)
                    || sequence.size() < 2) {
                return;
            }

            // PKCS#10 and X.509 share the signed envelope. CertificationRequestInfo has
            // three fields plus optional attributes; TBSCertificate has at least six.
            ASN1Encodable first = sequence.getObjectAt(0);
            ASN1Encodable second = sequence.getObjectAt(1);
            if (sequence.size() == 2
                    && CMSObjectIdentifiers.signedData.equals(first)
                    && second instanceof ASN1TaggedObject) {
                var holders = Pkcs7.certificates(ContentInfo.getInstance(sequence));
                certificates = CertificateMapper.bundle(holders, "DER", source);
            } else if (sequence.size() == 3
                    && first instanceof ASN1Sequence signed
                    && second instanceof ASN1Sequence
                    && sequence.getObjectAt(2) instanceof ASN1BitString) {
                if (signed.size() == 3 || signed.size() == 4) {
                    key =
                            KeyMapper.requestKey(CertificationRequest.getInstance(sequence), source)
                                    .orElse(null);
                } else {
                    var holder = new X509CertificateHolder(Certificate.getInstance(sequence));
                    certificates = List.of(CertificateMapper.observed(holder, "DER", source, null));
                }
            } else {
                key = parseKey(sequence, bytes, source);
            }
        } catch (IOException | RuntimeException unreadable) {
            return;
        }

        // Report only after every readable certificate in a bundle has been mapped.
        var location = FindingLocation.wholeFile();
        if (key != null) {
            context.addKey(key, location);
        }
        for (var certificate : certificates) {
            context.addCertificate(certificate.node(), certificate.holder(), location);
        }
    }

    @Nullable private static Key parseKey(
            @Nonnull ASN1Sequence sequence,
            @Nonnull byte[] bytes,
            @Nonnull DetectionLocation source)
            throws IOException {
        // Match the envelope before asking the key parser to validate its contents.
        ASN1Encodable first = sequence.getObjectAt(0);
        ASN1Encodable second = sequence.getObjectAt(1);
        if (sequence.size() == 2
                && first instanceof ASN1Sequence
                && second instanceof ASN1BitString) {
            return KeyMapper.publicKey(SubjectPublicKeyInfo.getInstance(sequence), source);
        }

        if (sequence.size() == 2
                && first instanceof ASN1Sequence
                && second instanceof ASN1OctetString) {
            // Other structures pair an identifier with an octet string, e.g. DigestInfo.
            EncryptedPrivateKeyInfo info = EncryptedPrivateKeyInfo.getInstance(sequence);
            return isKeyEncryption(info)
                    ? KeyMapper.encryptedPrivateKey(info.getEncryptionAlgorithm(), "DER", source)
                    : null;
        }

        // Private key containers and traditional keys start with an integer.
        if (!(first instanceof ASN1Integer number)) {
            return null;
        }
        if (sequence.size() >= 3
                && second instanceof ASN1Sequence
                && sequence.getObjectAt(2) instanceof ASN1OctetString) {
            return KeyMapper.privateKey(PrivateKeyInfo.getInstance(sequence), "DER", source);
        }

        // Traditional keys lack an algorithm identifier or PEM label. Require canonical DER;
        // the ASN.1 reader also accepts BER, which is needed for streamed CMS bundles above.
        if (!Arrays.equals(bytes, sequence.getEncoded(ASN1Encoding.DER))) {
            return null;
        }

        if (second instanceof ASN1Integer exponent) {
            return switch (sequence.size()) {
                case 2 -> rsaPublicKey(number.getValue(), exponent.getValue(), source);
                case 9, 10 -> rsaPrivateKey(sequence, source);
                default -> null;
            };
        }

        if (number.hasValue(1) && second instanceof ASN1OctetString && sequence.size() >= 3) {
            return ecPrivateKey(ECPrivateKey.getInstance(sequence), source);
        }

        return null;
    }

    @Nullable private static PublicKey rsaPublicKey(
            @Nonnull BigInteger modulus,
            @Nonnull BigInteger exponent,
            @Nonnull DetectionLocation source)
            throws IOException {
        // DSA/ECDSA signatures are also pairs of integers. Require a key-sized modulus and
        // a short exponent, then let Bouncy Castle reject e.g. a DH prime and generator.
        if (modulus.bitLength() < 512
                || exponent.bitLength() > 256
                || exponent.compareTo(BigInteger.ONE) <= 0) {
            return null;
        }

        var key = new RSAKeyParameters(false, modulus, exponent);
        return KeyMapper.publicKey(
                SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(key), source);
    }

    @Nullable private static PrivateKey rsaPrivateKey(
            @Nonnull ASN1Sequence sequence, @Nonnull DetectionLocation source) throws IOException {
        // Validate the required RSA fields before wrapping the key as PKCS#8.
        RSAPrivateKey key = RSAPrivateKey.getInstance(sequence);
        if (key.getModulus().bitLength() < 512
                || !key.getModulus().testBit(0)
                || !key.getPublicExponent().testBit(0)
                || key.getPublicExponent().compareTo(BigInteger.ONE) <= 0
                || key.getPublicExponent().compareTo(key.getModulus()) >= 0
                || !positiveIntegers(sequence, 1, 9)
                || !validOtherPrimes(sequence, key.getVersion())) {
            return null;
        }

        var rsa = new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE);
        return KeyMapper.privateKey(new PrivateKeyInfo(rsa, key), "DER", source);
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
                    || !positiveIntegers(triple, 0, 3)) {
                return false;
            }
        }

        return true;
    }

    private static boolean positiveIntegers(@Nonnull ASN1Sequence sequence, int from, int to) {
        for (int i = from; i < to; i++) {
            if (!(sequence.getObjectAt(i) instanceof ASN1Integer value)
                    || value.isNegative()
                    || value.hasValue(0)) {
                return false;
            }
        }

        return true;
    }

    @Nullable private static PrivateKey ecPrivateKey(
            @Nonnull ECPrivateKey key, @Nonnull DetectionLocation source) throws IOException {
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

        var ec = new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, parameters);
        return KeyMapper.privateKey(new PrivateKeyInfo(ec, key), "DER", source);
    }

    private static boolean isKeyEncryption(@Nonnull EncryptedPrivateKeyInfo info) {
        // PKCS#5 password-based schemes and the PKCS#12 PBE schemes.
        String scheme = info.getEncryptionAlgorithm().getAlgorithm().getId();
        return scheme.startsWith("1.2.840.113549.1.5.")
                || scheme.startsWith("1.2.840.113549.1.12.1.");
    }
}
