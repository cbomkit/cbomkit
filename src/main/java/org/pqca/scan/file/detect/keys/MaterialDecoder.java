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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.ASN1UTF8String;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.cms.SignedData;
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
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.util.io.pem.PemObject;
import org.pqca.scan.file.detect.keys.DecodedMaterial.DecodedCertificate;
import org.pqca.scan.file.detect.keys.DecodedMaterial.DecodedPrivateKey;
import org.pqca.scan.file.detect.keys.DecodedMaterial.DecodedPublicKey;
import org.pqca.scan.file.detect.keys.DecodedMaterial.EncryptedPrivateKey;
import org.pqca.scan.file.detect.keys.DecodedMaterial.OpenSslTrust;
import org.pqca.scan.file.detect.keys.DecodedMaterial.PemCipher;
import org.pqca.scan.file.detect.keys.DecodedMaterial.Pkcs8Scheme;

/** Decodes keys and certificates. Private key bytes stay in the decoder. */
final class MaterialDecoder {
    private MaterialDecoder() {}

    /**
     * @return the decoded objects, or nothing for a recognizable object of an unsupported type
     * @throws IOException for a truncated or malformed encoding
     * @throws GeneralSecurityException if the SSH parser cannot construct a key
     */
    @Nonnull
    static List<DecodedMaterial> decode(@Nonnull EncodedObject object)
            throws IOException, GeneralSecurityException {
        return switch (object.encoding()) {
            case PEM -> pem(object.label(), new String(object.body(), StandardCharsets.UTF_8));
            case DER -> der(object.body());
            case OPENPGP -> OpenPgpDecoder.decode(object.body());
            case OPENSSH_PUBLIC, SSH2_PUBLIC -> OpenSshDecoder.publicKeys(object);
            case WIREGUARD -> WireGuardConfig.decode(object);
        };
    }

    @Nonnull
    private static List<DecodedMaterial> pem(@Nonnull String label, @Nonnull String block)
            throws IOException {
        try (PEMParser parser = new PEMParser(new StringReader(block))) {
            // PEMParser does not handle the OpenSSH private-key container.
            if (label.equals("OPENSSH PRIVATE KEY")) {
                @Nullable PemObject object = parser.readPemObject();
                return object == null
                        ? List.of()
                        : List.of(OpenSshDecoder.privateKey(object.getContent()));
            }

            // Some tools label a PKCS#7 bundle CERTIFICATE, which the certificate parser rejects.
            if (label.equals("CERTIFICATE")) {
                @Nullable PemObject object = parser.readPemObject();
                return object == null ? List.of() : certificateOrBundle(object.getContent());
            }

            // OpenSSL appends local trust settings (X509_AUX) to the signed certificate.
            if (label.equals("TRUSTED CERTIFICATE")) {
                @Nullable PemObject object = parser.readPemObject();
                return object == null
                        ? List.of()
                        : List.of(trustedCertificate(object.getContent()));
            }

            // Let the standard parser dispatch the remaining PEM types.
            return switch (parser.readObject()) {
                case X509CertificateHolder holder -> List.of(new DecodedCertificate(holder, "PEM"));
                // A PKCS7 or CMS block holds a certificate set, as a .p7b in PEM form does.
                case ContentInfo info -> certificateSet(info, "PEM");
                case PEMKeyPair pair ->
                        List.of(new DecodedPrivateKey(pair.getPrivateKeyInfo(), "PEM"));
                case PrivateKeyInfo info -> List.of(new DecodedPrivateKey(info, "PEM"));
                case SubjectPublicKeyInfo info -> List.of(new DecodedPublicKey(info));
                case PKCS10CertificationRequest request -> requestKey(request.toASN1Structure());
                case PKCS8EncryptedPrivateKeyInfo info ->
                        List.of(
                                new EncryptedPrivateKey(
                                        "PEM",
                                        null,
                                        new Pkcs8Scheme(info.getEncryptionAlgorithm())));
                case PEMEncryptedKeyPair pair ->
                        List.of(
                                new EncryptedPrivateKey(
                                        "PEM",
                                        legacyKeyType(label),
                                        new PemCipher(pair.getDekAlgName())));
                case null, default -> List.of();
            };
        }
    }

    @Nonnull
    private static List<DecodedMaterial> der(@Nonnull byte[] bytes) throws IOException {
        // Require enough fields to distinguish the supported sequence layouts.
        if (!(ASN1Primitive.fromByteArray(bytes) instanceof ASN1Sequence sequence)
                || sequence.size() < 2) {
            return List.of();
        }

        // Match each outer structure before the corresponding parser validates it.
        ASN1Encodable first = sequence.getObjectAt(0);
        ASN1Encodable second = sequence.getObjectAt(1);
        if (sequence.size() == 2
                && CMSObjectIdentifiers.signedData.equals(first)
                && second instanceof ASN1TaggedObject) {
            return certificateSet(ContentInfo.getInstance(sequence), "DER");
        }

        if (sequence.size() == 3
                && first instanceof ASN1Sequence signed
                && second instanceof ASN1Sequence
                && sequence.getObjectAt(2) instanceof ASN1BitString) {
            // PKCS#10 and X.509 share the signed envelope. CertificationRequestInfo has
            // three fields plus optional attributes; TBSCertificate has at least six.
            if (signed.size() == 3 || signed.size() == 4) {
                return requestKey(CertificationRequest.getInstance(sequence));
            }
            return List.of(
                    new DecodedCertificate(
                            new X509CertificateHolder(Certificate.getInstance(sequence)), "DER"));
        }

        if (sequence.size() == 2
                && first instanceof ASN1Sequence
                && second instanceof ASN1BitString) {
            return List.of(new DecodedPublicKey(SubjectPublicKeyInfo.getInstance(sequence)));
        }

        if (sequence.size() == 2
                && first instanceof ASN1Sequence
                && second instanceof ASN1OctetString) {
            // Other structures pair an identifier with an octet string, e.g. DigestInfo.
            EncryptedPrivateKeyInfo info = EncryptedPrivateKeyInfo.getInstance(sequence);
            return isKeyEncryption(info)
                    ? List.of(
                            new EncryptedPrivateKey(
                                    "DER", null, new Pkcs8Scheme(info.getEncryptionAlgorithm())))
                    : List.of();
        }

        // Private key containers and traditional keys start with an integer.
        if (!(first instanceof ASN1Integer number)) {
            return List.of();
        }
        if (sequence.size() >= 3
                && second instanceof ASN1Sequence
                && sequence.getObjectAt(2) instanceof ASN1OctetString) {
            return List.of(new DecodedPrivateKey(PrivateKeyInfo.getInstance(sequence), "DER"));
        }

        // Traditional keys lack an algorithm identifier or PEM label. Require canonical DER;
        // the ASN.1 reader also accepts BER, which is needed for streamed CMS bundles above.
        if (!Arrays.equals(bytes, sequence.getEncoded(ASN1Encoding.DER))) {
            return List.of();
        }

        if (second instanceof ASN1Integer exponent) {
            return switch (sequence.size()) {
                case 2 -> rsaPublicKey(number.getValue(), exponent.getValue());
                case 9, 10 -> rsaPrivateKey(sequence);
                default -> List.of();
            };
        }

        if (number.hasValue(1) && second instanceof ASN1OctetString && sequence.size() >= 3) {
            return ecPrivateKey(ECPrivateKey.getInstance(sequence));
        }

        return List.of();
    }

    @Nonnull
    private static List<DecodedMaterial> rsaPublicKey(
            @Nonnull BigInteger modulus, @Nonnull BigInteger exponent) throws IOException {
        // DSA/ECDSA signatures are also pairs of integers. Require a key-sized modulus and
        // a short exponent, then let Bouncy Castle reject e.g. a DH prime and generator.
        if (modulus.bitLength() < 512
                || exponent.bitLength() > 256
                || exponent.compareTo(BigInteger.ONE) <= 0) {
            return List.of();
        }

        var key = new RSAKeyParameters(false, modulus, exponent);
        return List.of(
                new DecodedPublicKey(SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(key)));
    }

    @Nonnull
    private static List<DecodedMaterial> rsaPrivateKey(@Nonnull ASN1Sequence sequence)
            throws IOException {
        // Validate the required RSA fields before wrapping the key as PKCS#8.
        RSAPrivateKey key = RSAPrivateKey.getInstance(sequence);
        if (key.getModulus().bitLength() < 512
                || !key.getModulus().testBit(0)
                || !key.getPublicExponent().testBit(0)
                || key.getPublicExponent().compareTo(BigInteger.ONE) <= 0
                || key.getPublicExponent().compareTo(key.getModulus()) >= 0
                || !positiveIntegers(sequence, 1, 9)
                || !validOtherPrimes(sequence, key.getVersion())) {
            return List.of();
        }

        var rsa = new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE);
        return List.of(new DecodedPrivateKey(new PrivateKeyInfo(rsa, key), "DER"));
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

    @Nonnull
    private static List<DecodedMaterial> ecPrivateKey(@Nonnull ECPrivateKey key)
            throws IOException {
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
            return List.of();
        }

        // Reject out-of-range scalars and an optional public point at infinity.
        BigInteger scalar = key.getKey();
        if (scalar.signum() == 0 || scalar.compareTo(curve.getN()) >= 0) {
            return List.of();
        }
        @Nullable ASN1BitString point = key.getPublicKey();
        if (point != null && curve.getCurve().decodePoint(point.getOctets()).isInfinity()) {
            return List.of();
        }

        var ec = new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, parameters);
        return List.of(new DecodedPrivateKey(new PrivateKeyInfo(ec, key), "DER"));
    }

    @Nonnull
    private static List<DecodedMaterial> requestKey(@Nonnull CertificationRequest request) {
        var info = request.getCertificationRequestInfo();
        return info.getVersion().hasValue(0)
                ? List.of(new DecodedPublicKey(info.getSubjectPublicKeyInfo(), "PKCS#10 request"))
                : List.of();
    }

    /** A certificate, or the certificate set of a PKCS#7 bundle, as a CERTIFICATE block holds. */
    @Nonnull
    private static List<DecodedMaterial> certificateOrBundle(@Nonnull byte[] der)
            throws IOException {
        if (ASN1Primitive.fromByteArray(der) instanceof ASN1Sequence sequence
                && sequence.size() == 2
                && CMSObjectIdentifiers.signedData.equals(sequence.getObjectAt(0))) {
            return certificateSet(ContentInfo.getInstance(sequence), "PEM");
        }

        return List.of(new DecodedCertificate(new X509CertificateHolder(der), "PEM"));
    }

    /** Like a malformed extension, unreadable trust settings must not hide the certificate. */
    @Nonnull
    private static DecodedCertificate trustedCertificate(@Nonnull byte[] content)
            throws IOException {
        try (ASN1InputStream input = new ASN1InputStream(content)) {
            // Read the signed certificate independently of the trailing OpenSSL metadata.
            @Nullable ASN1Primitive certificate = input.readObject();
            if (certificate == null) {
                throw new IOException("Empty trusted certificate block");
            }
            var holder = new X509CertificateHolder(Certificate.getInstance(certificate));

            // Preserve the certificate even when the trust settings are malformed.
            @Nullable OpenSslTrust trust;
            try {
                trust = trustSettings(input.readObject());
            } catch (IOException | RuntimeException malformed) {
                trust = OpenSslTrust.UNREADABLE;
            }

            return new DecodedCertificate(holder, "PEM", trust);
        }
    }

    /**
     * OpenSSL's {@code X509_CERT_AUX}, whose fields are all optional but must appear in this order:
     * {@code trust SEQUENCE OF OBJECT IDENTIFIER}, {@code reject [0] IMPLICIT SEQUENCE OF OBJECT
     * IDENTIFIER}, {@code alias UTF8String}, {@code keyid OCTET STRING} and {@code other [1]
     * IMPLICIT SEQUENCE OF AlgorithmIdentifier}. Only the first two carry a trust decision.
     *
     * @throws IllegalArgumentException for a field OpenSSL's trust store would reject
     */
    @Nullable private static OpenSslTrust trustSettings(@Nullable ASN1Primitive aux) {
        if (aux == null) {
            return null;
        }

        // Track field order to reject duplicate or misplaced trust settings.
        @Nullable List<ASN1ObjectIdentifier> trusted = null;
        @Nullable List<ASN1ObjectIdentifier> rejected = null;
        int position = 0;
        for (ASN1Encodable field : ASN1Sequence.getInstance(aux)) {
            int order = auxField(field);
            if (order < position) {
                throw new IllegalArgumentException("Unexpected X509_AUX field");
            }
            position = order + 1;
            if (order == 0) {
                trusted = purposes((ASN1Sequence) field);
            } else if (order == 1) {
                rejected = purposes(ASN1Sequence.getInstance((ASN1TaggedObject) field, false));
            }
        }

        return trusted == null && rejected == null ? null : OpenSslTrust.of(trusted, rejected);
    }

    /** The position of a field in {@code X509_CERT_AUX}, or -1 if it is not one of them. */
    private static int auxField(@Nonnull ASN1Encodable field) {
        return switch (field) {
            case ASN1Sequence ignored -> 0;
            case ASN1TaggedObject tagged when tagged.hasContextTag(0) -> 1;
            case ASN1UTF8String ignored -> 2;
            case ASN1OctetString ignored -> 3;
            case ASN1TaggedObject tagged when tagged.hasContextTag(1) -> 4;
            default -> -1;
        };
    }

    @Nonnull
    private static List<ASN1ObjectIdentifier> purposes(@Nonnull ASN1Sequence identifiers) {
        List<ASN1ObjectIdentifier> purposes = new ArrayList<>(identifiers.size());
        for (ASN1Encodable identifier : identifiers) {
            purposes.add(ASN1ObjectIdentifier.getInstance(identifier));
        }

        return List.copyOf(purposes);
    }

    private static boolean isKeyEncryption(@Nonnull EncryptedPrivateKeyInfo info) {
        // PKCS#5 password-based schemes and the PKCS#12 PBE schemes.
        String scheme = info.getEncryptionAlgorithm().getAlgorithm().getId();
        return scheme.startsWith("1.2.840.113549.1.5.")
                || scheme.startsWith("1.2.840.113549.1.12.1.");
    }

    /**
     * The X.509 certificates of a CMS {@code SignedData}, as a PKCS#7 bundle such as a {@code .p7b}
     * stores a chain. A signature without certificates gives none. An entry that is not a readable
     * X.509 certificate, e.g. an attribute certificate, is skipped without dropping the others.
     */
    @Nonnull
    private static List<DecodedMaterial> certificateSet(
            @Nonnull ContentInfo info, @Nonnull String format) {
        // Only SignedData can supply the certificate set we need.
        if (!CMSObjectIdentifiers.signedData.equals(info.getContentType())) {
            return List.of();
        }
        @Nullable ASN1Set set = SignedData.getInstance(info.getContent()).getCertificates();
        if (set == null) {
            return List.of();
        }

        // Decode each certificate independently so one malformed entry cannot hide its siblings.
        List<DecodedMaterial> certificates = new ArrayList<>();
        for (ASN1Encodable entry : set) {
            try {
                certificates.add(
                        new DecodedCertificate(
                                new X509CertificateHolder(Certificate.getInstance(entry)), format));
            } catch (RuntimeException unreadable) {
                // Report the rest of the set.
            }
        }

        return certificates;
    }

    @Nullable private static String legacyKeyType(@Nonnull String label) {
        // A legacy encrypted block names its key type in the label.
        return switch (label) {
            case "RSA PRIVATE KEY" -> "RSA";
            case "DSA PRIVATE KEY" -> "DSA";
            case "EC PRIVATE KEY" -> "EC";
            default -> null;
        };
    }
}
