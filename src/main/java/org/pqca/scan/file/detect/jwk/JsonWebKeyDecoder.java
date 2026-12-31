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
package org.pqca.scan.file.detect.jwk;

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECNamedDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed448PublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.crypto.params.X448PrivateKeyParameters;
import org.bouncycastle.crypto.params.X448PublicKeyParameters;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;
import org.bouncycastle.util.BigIntegers;
import org.pqca.scan.file.detect.jwk.JsonObjectLocator.JsonObject;
import org.pqca.scan.file.detect.jwk.JsonObjectLocator.JsonString;

/**
 * Validates JSON Web Keys (RFC 7517, RFC 7518, RFC 8037 and RFC 9964) before any metadata is
 * reported. A private key must match its public members. Private and secret values never leave this
 * class. Cheap checks come first, so hostile input cannot make a scan slow.
 */
final class JsonWebKeyDecoder {
    @Nonnull private static final List<String> RSA_PRIVATE = List.of("p", "q", "dp", "dq", "qi");

    /** Larger moduli are rare. The limit also bounds the cost of checking a private exponent. */
    private static final int MAX_RSA_BITS = 8192;

    /** A short public exponent keeps the check of a private exponent cheap. */
    private static final int MAX_RSA_EXPONENT_BITS = 64;

    /** FIPS 204 derives an ML-DSA key pair from a seed of this size. */
    private static final int ML_DSA_SEED_BYTES = 32;

    private JsonWebKeyDecoder() {}

    /** Only a missing {@code use} is unspecified. Unrecognized values map to {@code OTHER}. */
    enum Purpose {
        UNSPECIFIED,
        SIGNATURE,
        ENCRYPTION,
        OTHER
    }

    /**
     * A validated key and the members that state its intended use.
     *
     * @param type the {@code kty}: {@code RSA}, {@code EC}, {@code OKP}, {@code AKP} or {@code oct}
     * @param curve the {@code crv} of an EC or OKP key
     * @param publicKey the key, or the public half of a private key; {@code null} for {@code oct}
     * @param secretBits the size of an {@code oct} key, otherwise 0
     * @param algorithm the {@code alg}, if it is a string
     * @param use the declared {@code use}, including unrecognized or malformed values
     * @param operations {@code null} if {@code key_ops} is absent, an empty list if it is empty or
     *     malformed, otherwise the declared operations
     */
    record JsonWebKey(
            @Nonnull String type,
            @Nullable String curve,
            @Nullable SubjectPublicKeyInfo publicKey,
            boolean privateKey,
            int secretBits,
            @Nullable String algorithm,
            @Nonnull Purpose use,
            @Nullable List<String> operations) {}

    /** A readable {@code x5c} certificate, its position and the base64 string it came from. */
    record ChainCertificate(
            int index, @Nonnull X509CertificateHolder holder, @Nonnull JsonString source) {}

    /** The validated key, or nothing for an unsupported {@code kty} or an invalid member. */
    @Nonnull
    static Optional<JsonWebKey> key(@Nonnull JsonObject jwk) {
        try {
            return Optional.ofNullable(
                    switch (string(jwk, "kty")) {
                        case "RSA" -> rsa(jwk);
                        case "EC" -> ec(jwk);
                        case "OKP" -> okp(jwk);
                        case "AKP" -> akp(jwk);
                        case "oct" -> secret(jwk);
                        default -> null;
                    });
        } catch (IOException | RuntimeException invalid) {
            // Bouncy Castle and the base64 decoder reject malformed values.
            return Optional.empty();
        }
    }

    /**
     * The readable certificates of {@code x5c}, each standard base64 DER. Index 0 is the
     * certificate that RFC 7517 Section 4.7 requires to contain the key. {@code x5u} is never
     * fetched.
     */
    @Nonnull
    static List<ChainCertificate> chain(@Nonnull JsonObject jwk) {
        if (!(jwk.members().get("x5c") instanceof List<?> entries)) {
            return List.of();
        }

        // Each entry can fail without hiding the rest of the chain.
        List<ChainCertificate> chain = new ArrayList<>();
        for (int index = 0; index < entries.size(); index++) {
            if (entries.get(index) instanceof JsonString entry) {
                try {
                    byte[] der = Base64.getDecoder().decode(entry.value());
                    chain.add(new ChainCertificate(index, new X509CertificateHolder(der), entry));
                } catch (IOException | RuntimeException unreadable) {
                    // Report the rest of the chain.
                }
            }
        }
        return chain;
    }

    /** RFC 7517 Section 4.7: the first certificate's key must match the other members. */
    static boolean certifies(@Nonnull X509CertificateHolder leaf, @Nonnull JsonWebKey key) {
        @Nullable SubjectPublicKeyInfo stated = key.publicKey();
        if (stated == null) {
            return false;
        }
        try {
            // Identical encodings match without parsing either key.
            SubjectPublicKeyInfo certified = leaf.getSubjectPublicKeyInfo();
            if (Arrays.equals(
                    certified.getEncoded(ASN1Encoding.DER), stated.getEncoded(ASN1Encoding.DER))) {
                return true;
            }

            // Only RSA-PSS and EC keys with explicit parameters have other encodings of the same
            // key. Any other algorithm, e.g. a large DSA key, cannot match.
            ASN1ObjectIdentifier oid = certified.getAlgorithm().getAlgorithm();
            ASN1ObjectIdentifier own = stated.getAlgorithm().getAlgorithm();
            boolean rsa =
                    PKCSObjectIdentifiers.id_RSASSA_PSS.equals(oid)
                            && PKCSObjectIdentifiers.rsaEncryption.equals(own);
            boolean ec = X9ObjectIdentifiers.id_ecPublicKey.equals(oid) && oid.equals(own);
            if (!rsa && !ec) {
                return false;
            }

            // Compare the key values rather than their encodings.
            var a = PublicKeyFactory.createKey(certified);
            var b = PublicKeyFactory.createKey(stated);
            if (a instanceof RSAKeyParameters x && b instanceof RSAKeyParameters y) {
                return x.getModulus().equals(y.getModulus())
                        && x.getExponent().equals(y.getExponent());
            }
            if (a instanceof ECPublicKeyParameters x && b instanceof ECPublicKeyParameters y) {
                // The certificate can state the curve by its parameters instead of its name.
                return Arrays.equals(x.getQ().getEncoded(false), y.getQ().getEncoded(false))
                        && x.getParameters().getN().equals(y.getParameters().getN())
                        && x.getParameters().getG().equals(y.getParameters().getG());
            }
            return false;
        } catch (IOException | RuntimeException unsupported) {
            return false;
        }
    }

    @Nonnull
    private static JsonWebKey rsa(@Nonnull JsonObject jwk) throws IOException {
        // Reject sizes and values that cannot form a usable key before any exponentiation.
        BigInteger n = unsigned(jwk, "n");
        BigInteger e = unsigned(jwk, "e");
        if (n.bitLength() > MAX_RSA_BITS
                || !n.testBit(0)
                || !e.testBit(0)
                || e.bitLength() > MAX_RSA_EXPONENT_BITS
                || e.compareTo(BigInteger.ONE) <= 0
                || e.compareTo(n) >= 0
                || BigIntegers.hasAnySmallFactors(n)) {
            throw invalid();
        }

        // Private members must agree with n and e.
        boolean secret = jwk.members().containsKey("d");
        if (secret) {
            checkRsaPrivateKey(jwk, n, e);
        } else if (RSA_PRIVATE.stream().anyMatch(jwk.members()::containsKey)) {
            // CRT members without d are not a private key, but they are private values.
            throw invalid();
        }

        // A primality test of n costs too much per key on hostile input, so skip Bouncy Castle's.
        return key(jwk, null, new RSAKeyParameters(false, n, e, true), secret);
    }

    /** RFC 7518 Section 6.3.2: d alone, or d with p, q, dp, dq, qi and, for more primes, oth. */
    private static void checkRsaPrivateKey(
            @Nonnull JsonObject jwk, @Nonnull BigInteger n, @Nonnull BigInteger e) {
        BigInteger one = BigInteger.ONE;
        BigInteger d = unsigned(jwk, "d");
        if (d.compareTo(one) <= 0 || d.compareTo(n) >= 0) {
            throw invalid();
        }

        // Without both primes of n, d must undo e for a sample value. The short e bounds the cost.
        boolean twoPrimes =
                RSA_PRIVATE.stream().anyMatch(jwk.members()::containsKey)
                        && !jwk.members().containsKey("oth");
        if (!twoPrimes) {
            BigInteger sample = BigInteger.TWO;
            if (!sample.modPow(e, n).modPow(d, n).equals(sample)) {
                throw invalid();
            }
            return;
        }

        // With the primes, d must invert e modulo lambda(n) = lcm(p - 1, q - 1).
        BigInteger p = unsigned(jwk, "p");
        BigInteger q = unsigned(jwk, "q");
        if (p.compareTo(one) <= 0 || q.compareTo(one) <= 0 || !p.multiply(q).equals(n)) {
            throw invalid();
        }
        BigInteger p1 = p.subtract(one);
        BigInteger q1 = q.subtract(one);
        BigInteger lambda = p1.divide(p1.gcd(q1)).multiply(q1);
        boolean consistent =
                e.multiply(d).mod(lambda).equals(one)
                        && unsigned(jwk, "dp").equals(d.mod(p1))
                        && unsigned(jwk, "dq").equals(d.mod(q1))
                        && unsigned(jwk, "qi").multiply(q).mod(p).equals(one);
        if (!consistent) {
            throw invalid();
        }
    }

    @Nonnull
    private static JsonWebKey ec(@Nonnull JsonObject jwk) throws IOException {
        String curve = string(jwk, "crv");
        ASN1ObjectIdentifier oid =
                switch (curve) {
                    case "P-256" -> SECObjectIdentifiers.secp256r1;
                    case "P-384" -> SECObjectIdentifiers.secp384r1;
                    case "P-521" -> SECObjectIdentifiers.secp521r1;
                    case "secp256k1" -> SECObjectIdentifiers.secp256k1;
                    default -> throw invalid();
                };

        // RFC 7518 Section 6.2.1: each coordinate has the full size of the field. Decoding
        // rejects a point that is not on the curve.
        X9ECParameters parameters = CustomNamedCurves.getByOID(oid);
        int size = (parameters.getCurve().getFieldSize() + 7) / 8;
        byte[] point = new byte[1 + 2 * size];
        point[0] = 0x04;
        System.arraycopy(octets(jwk, "x", size), 0, point, 1, size);
        System.arraycopy(octets(jwk, "y", size), 0, point, 1 + size, size);
        ECPoint q = parameters.getCurve().decodePoint(point);

        // A private d must produce the public point.
        boolean secret = jwk.members().containsKey("d");
        if (secret) {
            BigInteger order = parameters.getN();
            BigInteger d = new BigInteger(1, octets(jwk, "d", (order.bitLength() + 7) / 8));
            if (d.signum() == 0
                    || d.compareTo(order) >= 0
                    || !new FixedPointCombMultiplier().multiply(parameters.getG(), d).equals(q)) {
                throw invalid();
            }
        }

        var domain = new ECNamedDomainParameters(oid, parameters);
        return key(jwk, curve, new ECPublicKeyParameters(q, domain), secret);
    }

    @Nonnull
    private static JsonWebKey okp(@Nonnull JsonObject jwk) throws IOException {
        String curve = string(jwk, "crv");
        byte[] x = octets(jwk, "x");
        @Nullable byte[] d = jwk.members().containsKey("d") ? octets(jwk, "d") : null;

        // Each constructor checks the length. Ed25519 and Ed448 also decode the point.
        AsymmetricKeyParameter publicKey;
        @Nullable AsymmetricKeyParameter derived;
        switch (curve) {
            case "Ed25519" -> {
                publicKey = new Ed25519PublicKeyParameters(x);
                derived = d == null ? null : new Ed25519PrivateKeyParameters(d).generatePublicKey();
            }
            case "Ed448" -> {
                publicKey = new Ed448PublicKeyParameters(x);
                derived = d == null ? null : new Ed448PrivateKeyParameters(d).generatePublicKey();
            }
            case "X25519" -> {
                publicKey = new X25519PublicKeyParameters(x);
                derived = d == null ? null : new X25519PrivateKeyParameters(d).generatePublicKey();
            }
            case "X448" -> {
                publicKey = new X448PublicKeyParameters(x);
                derived = d == null ? null : new X448PrivateKeyParameters(d).generatePublicKey();
            }
            default -> throw invalid();
        }

        // RFC 8037 Section 2: x is the public key of d, which for EdDSA is the seed.
        if (derived != null
                && !Arrays.equals(
                        spki(derived).getEncoded(ASN1Encoding.DER),
                        spki(publicKey).getEncoded(ASN1Encoding.DER))) {
            throw invalid();
        }
        return key(jwk, curve, publicKey, d != null);
    }

    @Nonnull
    private static JsonWebKey akp(@Nonnull JsonObject jwk) throws IOException {
        // RFC 9964 Section 3: alg is required and names the parameter set.
        MLDSAParameters parameters =
                switch (string(jwk, "alg")) {
                    case "ML-DSA-44" -> MLDSAParameters.ml_dsa_44;
                    case "ML-DSA-65" -> MLDSAParameters.ml_dsa_65;
                    case "ML-DSA-87" -> MLDSAParameters.ml_dsa_87;
                    default -> throw invalid();
                };

        // The constructor checks the length, which differs for each parameter set.
        var publicKey = new MLDSAPublicKeyParameters(parameters, octets(jwk, "pub"));

        // RFC 9964 Section 4: priv is the seed, never the expanded key. It must produce pub.
        boolean secret = jwk.members().containsKey("priv");
        if (secret) {
            byte[] seed = octets(jwk, "priv", ML_DSA_SEED_BYTES);
            var derived = new MLDSAPrivateKeyParameters(parameters, seed);
            if (!Arrays.equals(derived.getPublicKey(), publicKey.getEncoded())) {
                throw invalid();
            }
        }
        return key(jwk, null, publicKey, secret);
    }

    @Nonnull
    private static JsonWebKey secret(@Nonnull JsonObject jwk) {
        int bits = octets(jwk, "k").length * Byte.SIZE;
        return new JsonWebKey(
                "oct", null, null, true, bits, hint(jwk, "alg"), use(jwk), operations(jwk));
    }

    @Nonnull
    private static JsonWebKey key(
            @Nonnull JsonObject jwk,
            @Nullable String curve,
            @Nonnull AsymmetricKeyParameter publicKey,
            boolean secret)
            throws IOException {
        return new JsonWebKey(
                string(jwk, "kty"),
                curve,
                spki(publicKey),
                secret,
                0,
                hint(jwk, "alg"),
                use(jwk),
                operations(jwk));
    }

    @Nonnull
    private static SubjectPublicKeyInfo spki(@Nonnull AsymmetricKeyParameter key)
            throws IOException {
        return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(key);
    }

    /** An optional member that states the key's intended use. Other JSON types are ignored. */
    @Nullable private static String hint(@Nonnull JsonObject jwk, @Nonnull String name) {
        return jwk.members().get(name) instanceof JsonString value ? value.value() : null;
    }

    @Nonnull
    private static Purpose use(@Nonnull JsonObject jwk) {
        // JSON null is a supplied value, so check presence before reading the string.
        if (!jwk.members().containsKey("use")) {
            return Purpose.UNSPECIFIED;
        }

        // Unknown and non-string values cannot establish a standard key use.
        return switch (hint(jwk, "use")) {
            case "sig" -> Purpose.SIGNATURE;
            case "enc" -> Purpose.ENCRYPTION;
            case null, default -> Purpose.OTHER;
        };
    }

    /** RFC 7517 Section 4.3: a declared list must contain distinct strings. */
    @Nullable private static List<String> operations(@Nonnull JsonObject jwk) {
        // Keep an omitted key_ops distinct from a declaration with no usable operations.
        if (!jwk.members().containsKey("key_ops")) {
            return null;
        }
        if (!(jwk.members().get("key_ops") instanceof List<?> entries)) {
            return List.of();
        }

        // Reject the entire list if any entry is malformed or repeated.
        List<String> operations = new ArrayList<>();
        var seen = new HashSet<String>();
        for (Object entry : entries) {
            if (!(entry instanceof JsonString operation) || !seen.add(operation.value())) {
                return List.of();
            }
            operations.add(operation.value());
        }
        return List.copyOf(operations);
    }

    @Nonnull
    private static String string(@Nonnull JsonObject jwk, @Nonnull String name) {
        if (jwk.members().get(name) instanceof JsonString value) {
            return value.value();
        }
        throw invalid();
    }

    /** RFC 7515 Section 2: base64url, which Java also accepts with padding. */
    @Nonnull
    private static byte[] octets(@Nonnull JsonObject jwk, @Nonnull String name) {
        byte[] value = Base64.getUrlDecoder().decode(string(jwk, name));
        if (value.length == 0) {
            throw invalid();
        }
        return value;
    }

    @Nonnull
    private static byte[] octets(@Nonnull JsonObject jwk, @Nonnull String name, int length) {
        byte[] value = octets(jwk, name);
        if (value.length != length) {
            throw invalid();
        }
        return value;
    }

    /** RFC 7518 Section 2: Base64urlUInt, an unsigned big-endian integer. */
    @Nonnull
    private static BigInteger unsigned(@Nonnull JsonObject jwk, @Nonnull String name) {
        return new BigInteger(1, octets(jwk, name));
    }

    /** Without a message: the caller discards the key without logging member values. */
    @Nonnull
    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException();
    }
}
