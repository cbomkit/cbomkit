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

import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.HMAC;
import com.ibm.mapper.model.algorithms.MGF1;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.mode.KW;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.mapper.model.padding.PKCS1;
import com.ibm.mapper.utils.DetectionLocation;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.util.EnumSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder;
import org.pqca.scan.file.detect.jwk.JsonWebKeyDecoder.JsonWebKey;
import org.pqca.scan.file.detect.jwk.JsonWebKeyDecoder.Purpose;
import org.pqca.scan.file.material.Asn1AlgorithmMapper;

/**
 * Selects the algorithm a JSON Web Key is for. An RFC 7518 {@code alg} applies if it fits the key
 * and agrees with {@code use} and {@code key_ops}. Without {@code alg}, those two only tell ECDSA
 * from ECDH: an RSA key serves either purpose and an OKP curve names a single algorithm. An AKP key
 * always has an {@code alg}, which names its algorithm.
 */
final class JsonWebKeyAlgorithms {
    @Nonnull
    private static final DefaultSignatureAlgorithmIdentifierFinder SIGNATURES =
            new DefaultSignatureAlgorithmIdentifierFinder();

    @Nonnull
    private static final Map<String, String> ECDSA_CURVES =
            Map.of("ES256", "P-256", "ES384", "P-384", "ES512", "P-521", "ES256K", "secp256k1");

    @Nonnull
    private static final Set<String> RSA_SIGNATURES =
            Set.of("RS256", "RS384", "RS512", "PS256", "PS384", "PS512");

    @Nonnull private static final Set<String> MACS = Set.of("HS256", "HS384", "HS512");

    @Nonnull
    private static final Set<String> KEY_AGREEMENT =
            Set.of("ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW");

    @Nonnull private static final Set<String> SIGNING = Set.of("sign", "verify");
    @Nonnull private static final Set<String> WRAPPING = Set.of("wrapKey", "unwrapKey");

    @Nonnull
    private static final Set<String> ENCRYPTION =
            Set.of("encrypt", "decrypt", "wrapKey", "unwrapKey", "deriveKey", "deriveBits");

    private JsonWebKeyAlgorithms() {}

    /** The algorithm of an asymmetric key, refining the one its public key identifies. */
    @Nonnull
    static IAlgorithm asymmetric(
            @Nonnull JsonWebKey key,
            @Nonnull IAlgorithm decoded,
            @Nonnull DetectionLocation location) {
        return switch (key.type()) {
            case "RSA" -> rsa(key, location).orElse(decoded);
            case "EC" -> ec(key, decoded, location);
            default -> decoded;
        };
    }

    /** The algorithm {@code alg} names for a symmetric key of this size, if any. */
    @Nonnull
    static Optional<IAlgorithm> secret(
            @Nonnull JsonWebKey key, @Nonnull DetectionLocation location) {
        // Reject conflicting signing and encryption hints before checking the specific operation.
        String alg = alg(key);
        if (!agrees(key, MACS.contains(alg) ? Purpose.SIGNATURE : Purpose.ENCRYPTION)) {
            return Optional.empty();
        }

        // AES identifiers fix the key size. Keep the actual length even for short HMAC keys.
        int bits = key.secretBits();
        return Optional.ofNullable(
                switch (alg) {
                    case "HS256", "HS384", "HS512" -> new HMAC(new SHA2(digestBits(alg), location));
                    case "A128KW", "A192KW", "A256KW" ->
                            aesBits(alg) == bits
                                    ? new AES(
                                            KeyWrap.class,
                                            new AES(bits, new KW(location), location))
                                    : null;
                    case "A128GCM", "A192GCM", "A256GCM" ->
                            aesBits(alg) == bits
                                    ? new AES(bits, new GCM(location), location)
                                    : null;
                    // RFC 7518 Section 4.7: the primitive distinguishes wrapping from content
                    // encryption even though both use the same AES-GCM name.
                    case "A128GCMKW", "A192GCMKW", "A256GCMKW" ->
                            aesBits(alg) == bits && permitsWrapping(key)
                                    ? new AES(
                                            KeyWrap.class,
                                            new AES(bits, new GCM(location), location))
                                    : null;
                    default -> null;
                });
    }

    /** A wrapping key may omit either hint, but every declared operation must be for wrapping. */
    private static boolean permitsWrapping(@Nonnull JsonWebKey key) {
        // RFC 7517 groups key wrapping under the encryption use.
        if (key.use() != Purpose.UNSPECIFIED && key.use() != Purpose.ENCRYPTION) {
            return false;
        }

        // Without key_ops, alg is enough. An empty or malformed list allows no operations.
        var operations = key.operations();
        if (operations == null) {
            return true;
        }
        return !operations.isEmpty() && operations.stream().allMatch(WRAPPING::contains);
    }

    @Nonnull
    private static Optional<IAlgorithm> rsa(
            @Nonnull JsonWebKey key, @Nonnull DetectionLocation location) {
        String alg = alg(key);
        if (!agrees(key, RSA_SIGNATURES.contains(alg) ? Purpose.SIGNATURE : Purpose.ENCRYPTION)) {
            return Optional.empty();
        }
        return switch (alg) {
            case "RS256", "RS384", "RS512" ->
                    signature("SHA" + digestBits(alg) + "withRSA", location);
            // RFC 7518 Section 3.5: the digest, the mask and the salt length all follow the name.
            case "PS256", "PS384", "PS512" ->
                    signature("SHA" + digestBits(alg) + "withRSAandMGF1", location);
            // RFC 7518 Section 4.3: RSA-OAEP uses SHA-1 for both the digest and MGF1.
            case "RSA-OAEP" -> Optional.of(oaep(SHA::new, location));
            case "RSA-OAEP-256", "RSA-OAEP-384", "RSA-OAEP-512" ->
                    Optional.of(oaep(l -> new SHA2(digestBits(alg), l), location));
            case "RSA1_5" -> {
                var encryption = new RSA(location);
                encryption.put(new PKCS1(location));
                yield Optional.of(encryption);
            }
            default -> Optional.empty();
        };
    }

    @Nonnull
    private static RSA oaep(
            @Nonnull Function<DetectionLocation, MessageDigest> digest,
            @Nonnull DetectionLocation location) {
        var encryption = new RSA(location);
        encryption.put(new OAEP(digest.apply(location), new MGF1(digest.apply(location))));
        return encryption;
    }

    @Nonnull
    private static IAlgorithm ec(
            @Nonnull JsonWebKey key,
            @Nonnull IAlgorithm decoded,
            @Nonnull DetectionLocation location) {
        @Nullable EllipticCurve curve =
                decoded.hasChildOfType(EllipticCurve.class)
                        .map(EllipticCurve.class::cast)
                        .orElse(null);
        if (curve == null) {
            return decoded;
        }
        String alg = alg(key);
        if (ECDSA_CURVES.containsKey(alg)) {
            // RFC 7518 Section 3.4 and RFC 8812: each ES algorithm fixes the curve and the digest.
            if (!ECDSA_CURVES.get(alg).equals(key.curve()) || !agrees(key, Purpose.SIGNATURE)) {
                return decoded;
            }
            int bits = alg.equals("ES256K") ? 256 : digestBits(alg);
            return signature("SHA" + bits + "withECDSA", location)
                    .map(ecdsa -> {
                        ecdsa.put(curve);
                        return ecdsa;
                    })
                    .orElse(decoded);
        }
        if (KEY_AGREEMENT.contains(alg)) {
            return agrees(key, Purpose.ENCRYPTION) ? new ECDH(curve) : decoded;
        }
        // An alg for another key type, or one the scanner does not know, decides nothing.
        if (!alg.isEmpty()) {
            return decoded;
        }
        var stated = purposes(key);
        if (stated.equals(EnumSet.of(Purpose.SIGNATURE))) {
            return new ECDSA(curve, location);
        }
        return stated.equals(EnumSet.of(Purpose.ENCRYPTION)) ? new ECDH(curve) : decoded;
    }

    /** Certificates name the same schemes, so both report the same algorithm and identifier. */
    @Nonnull
    private static Optional<IAlgorithm> signature(
            @Nonnull String name, @Nonnull DetectionLocation location) {
        return Asn1AlgorithmMapper.signatureAlgorithm(SIGNATURES.find(name), location)
                .map(IAlgorithm.class::cast);
    }

    /** Neither {@code use} nor {@code key_ops} states the other purpose. */
    private static boolean agrees(@Nonnull JsonWebKey key, @Nonnull Purpose purpose) {
        var stated = purposes(key);
        stated.remove(purpose);
        return stated.isEmpty();
    }

    @Nonnull
    private static EnumSet<Purpose> purposes(@Nonnull JsonWebKey key) {
        // Only the two standard uses identify a purpose.
        var stated = EnumSet.noneOf(Purpose.class);
        if (key.use() == Purpose.SIGNATURE || key.use() == Purpose.ENCRYPTION) {
            stated.add(key.use());
        }

        // Collect any additional purposes stated by key_ops.
        var operations = key.operations();
        if (operations == null) {
            return stated;
        }
        for (String operation : operations) {
            if (SIGNING.contains(operation)) {
                stated.add(Purpose.SIGNATURE);
            } else if (ENCRYPTION.contains(operation)) {
                stated.add(Purpose.ENCRYPTION);
            }
        }
        return stated;
    }

    @Nonnull
    private static String alg(@Nonnull JsonWebKey key) {
        return key.algorithm() == null ? "" : key.algorithm();
    }

    /** The digest size that ends the name, e.g. 256 in {@code PS256} or {@code RSA-OAEP-256}. */
    private static int digestBits(@Nonnull String alg) {
        return Integer.parseInt(alg.substring(alg.length() - 3));
    }

    /** The AES key size in the name, e.g. 128 in {@code A128KW}. */
    private static int aesBits(@Nonnull String alg) {
        return Integer.parseInt(alg.substring(1, 4));
    }
}
