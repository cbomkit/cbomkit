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
package org.pqca.fixture;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.edec.EdECObjectIdentifiers;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X448PrivateKeyParameters;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jcajce.interfaces.MLDSAPublicKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** Builds JSON Web Keys and certificates from generated key pairs. */
public final class JsonWebKeys {
    private static final Map<ASN1ObjectIdentifier, String> CURVES =
            Map.of(
                    SECObjectIdentifiers.secp256r1, "P-256",
                    SECObjectIdentifiers.secp384r1, "P-384",
                    SECObjectIdentifiers.secp521r1, "P-521",
                    SECObjectIdentifiers.secp256k1, "secp256k1",
                    EdECObjectIdentifiers.id_Ed25519, "Ed25519",
                    EdECObjectIdentifiers.id_Ed448, "Ed448",
                    EdECObjectIdentifiers.id_X25519, "X25519",
                    EdECObjectIdentifiers.id_X448, "X448");

    private JsonWebKeys() {}

    /**
     * A key pair for {@code RSA}, an EC curve such as {@code secp256r1}, an OKP curve, or an ML-DSA
     * parameter set such as {@code ML-DSA-65}.
     */
    public static KeyPair pair(String algorithm) throws Exception {
        if (algorithm.equals("RSA")) {
            var generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        }
        if (algorithm.startsWith("Ed")
                || algorithm.startsWith("X")
                || algorithm.startsWith("ML-DSA")) {
            return KeyPairGenerator.getInstance(algorithm, new BouncyCastleProvider())
                    .generateKeyPair();
        }
        var generator = KeyPairGenerator.getInstance("EC", new BouncyCastleProvider());
        generator.initialize(new ECGenParameterSpec(algorithm));
        return generator.generateKeyPair();
    }

    /** The public members, plus the private ones when {@code withPrivate} is set. */
    public static Map<String, Object> jwk(KeyPair pair, boolean withPrivate) throws Exception {
        var jwk = new LinkedHashMap<String, Object>();
        var info = SubjectPublicKeyInfo.getInstance(pair.getPublic().getEncoded());
        switch (pair.getPublic()) {
            case RSAPublicKey key -> {
                jwk.put("kty", "RSA");
                jwk.put("n", unsigned(key.getModulus(), 0));
                jwk.put("e", unsigned(key.getPublicExponent(), 0));
                if (withPrivate) {
                    var secret = (RSAPrivateCrtKey) pair.getPrivate();
                    jwk.put("d", unsigned(secret.getPrivateExponent(), 0));
                    jwk.put("p", unsigned(secret.getPrimeP(), 0));
                    jwk.put("q", unsigned(secret.getPrimeQ(), 0));
                    jwk.put("dp", unsigned(secret.getPrimeExponentP(), 0));
                    jwk.put("dq", unsigned(secret.getPrimeExponentQ(), 0));
                    jwk.put("qi", unsigned(secret.getCrtCoefficient(), 0));
                }
            }
            case ECPublicKey key -> {
                int size = (key.getParams().getCurve().getField().getFieldSize() + 7) / 8;
                var curve = ASN1ObjectIdentifier.getInstance(info.getAlgorithm().getParameters());
                jwk.put("kty", "EC");
                jwk.put("crv", CURVES.get(curve));
                jwk.put("x", unsigned(key.getW().getAffineX(), size));
                jwk.put("y", unsigned(key.getW().getAffineY(), size));
                if (withPrivate) {
                    jwk.put("d", unsigned(((ECPrivateKey) pair.getPrivate()).getS(), size));
                }
            }
            case MLDSAPublicKey key -> {
                jwk.put("kty", "AKP");
                jwk.put("alg", key.getParameterSpec().getName());
                jwk.put("pub", base64url(key.getPublicData()));
                if (withPrivate) {
                    jwk.put("priv", base64url(((MLDSAPrivateKey) pair.getPrivate()).getSeed()));
                }
            }
            default -> {
                jwk.put("kty", "OKP");
                jwk.put("crv", CURVES.get(info.getAlgorithm().getAlgorithm()));
                jwk.put("x", base64url(info.getPublicKeyData().getOctets()));
                if (withPrivate) {
                    jwk.put(
                            "d",
                            base64url(
                                    switch (PrivateKeyFactory.createKey(
                                            pair.getPrivate().getEncoded())) {
                                        case Ed25519PrivateKeyParameters ed -> ed.getEncoded();
                                        case Ed448PrivateKeyParameters ed -> ed.getEncoded();
                                        case X25519PrivateKeyParameters x -> x.getEncoded();
                                        case X448PrivateKeyParameters x -> x.getEncoded();
                                        default ->
                                                throw new IllegalArgumentException(
                                                        pair.getPublic().getAlgorithm());
                                    }));
                }
            }
        }
        return jwk;
    }

    public static Map<String, Object> secret(byte[] key) {
        var jwk = new LinkedHashMap<String, Object>();
        jwk.put("kty", "oct");
        jwk.put("k", base64url(key));
        return jwk;
    }

    /** A certificate for {@code subject}, signed by {@code issuer} under the issuer's name. */
    public static X509CertificateHolder certificate(
            KeyPair subject, String subjectName, KeyPair issuer, String issuerName)
            throws Exception {
        String algorithm =
                switch (issuer.getPublic().getAlgorithm()) {
                    case "RSA" -> "SHA256withRSA";
                    case "EC" -> "SHA256withECDSA";
                    default -> "Ed25519";
                };
        return new JcaX509v3CertificateBuilder(
                        new X500Name("CN=" + issuerName),
                        BigInteger.ONE,
                        new Date(0),
                        new Date(86_400_000L),
                        new X500Name("CN=" + subjectName),
                        subject.getPublic())
                .build(new JcaContentSignerBuilder(algorithm).build(issuer.getPrivate()));
    }

    /** The standard base64 DER that {@code x5c} holds. */
    public static String x5c(X509CertificateHolder certificate) throws Exception {
        return Base64.getEncoder().encodeToString(certificate.getEncoded());
    }

    public static String base64url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String unsigned(BigInteger value, int size) {
        byte[] bytes = value.toByteArray();
        if (bytes[0] == 0 && bytes.length > 1) {
            bytes = Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        if (size > bytes.length) {
            byte[] padded = new byte[size];
            System.arraycopy(bytes, 0, padded, size - bytes.length, bytes.length);
            bytes = padded;
        }
        return base64url(bytes);
    }
}
