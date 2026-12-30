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

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SecretKey;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.pqca.fixture.JsonWebKeys;
import org.pqca.scan.file.detect.DetectorTestSupport;
import org.pqca.scan.file.detect.DetectorTestSupport.Findings;
import org.pqca.scan.file.detect.FileContent;

class JsonWebKeyDetectorTest {
    private static final ObjectMapper JSON = new ObjectMapper();

    private static Findings detect(String path, String text) {
        return DetectorTestSupport.detect(new JsonWebKeyDetector(), FileContent.ofText(path, text));
    }

    /** The full chain, including credentials and the post-processors. */
    private static Findings scan(String path, String text) {
        return DetectorTestSupport.scan(FileContent.ofText(path, text));
    }

    private static Key single(Object jwk) throws Exception {
        List<INode> nodes = detect("key.json", JSON.writeValueAsString(jwk)).nodes();
        assertEquals(1, nodes.size(), nodes::toString);
        return assertInstanceOf(Key.class, nodes.getFirst());
    }

    private static Algorithm algorithm(Key key) {
        return key.getChildren().values().stream()
                .filter(Algorithm.class::isInstance)
                .map(Algorithm.class::cast)
                .findFirst()
                .orElseThrow(() -> new AssertionError("No algorithm: " + key.getChildren()));
    }

    private static Map<String, Object> with(Map<String, Object> jwk, Object... members) {
        var copy = new LinkedHashMap<>(jwk);
        for (int i = 0; i < members.length; i += 2) {
            copy.put((String) members[i], members[i + 1]);
        }
        return copy;
    }

    @ParameterizedTest
    @CsvSource({
        "RSA, RSA, 1.2.840.113549.1.1.1",
        "secp256r1, EC-secp256r1, 1.2.840.10045.2.1",
        "secp384r1, EC-secp384r1, 1.2.840.10045.2.1",
        "secp521r1, EC-secp521r1, 1.2.840.10045.2.1",
        "secp256k1, EC-secp256k1, 1.2.840.10045.2.1",
        "Ed25519, Ed25519, 1.3.101.112",
        "Ed448, Ed448, 1.3.101.113",
        "X25519, x25519, 1.3.101.110",
        "X448, x448, 1.3.101.111",
        "ML-DSA-44, ML-DSA-44, 2.16.840.1.101.3.4.3.17",
        "ML-DSA-65, ML-DSA-65, 2.16.840.1.101.3.4.3.18",
        "ML-DSA-87, ML-DSA-87, 2.16.840.1.101.3.4.3.19",
    })
    void publicAndPrivateKeysReportTheirAlgorithmAndPublicValue(
            String type, String name, String oid) throws Exception {
        KeyPair pair = JsonWebKeys.pair(type);
        var publicKey = assertInstanceOf(PublicKey.class, single(JsonWebKeys.jwk(pair, false)));
        assertEquals("DER", publicKey.getKeyFormat().orElseThrow());
        assertArrayEquals(
                pair.getPublic().getEncoded(), publicKey.getPublicKeyContent().orElseThrow());
        assertEquals(name, algorithm(publicKey).asString());
        assertEquals(oid, algorithm(publicKey).getChildren().get(Oid.class).asString());

        var privateKey = assertInstanceOf(PrivateKey.class, single(JsonWebKeys.jwk(pair, true)));
        assertEquals("JWK", privateKey.getKeyFormat().orElseThrow());
        assertEquals(name, algorithm(privateKey).asString());
        if (type.equals("RSA")) {
            assertEquals("2048", privateKey.getChildren().get(KeyLength.class).asString());
        }
    }

    @ParameterizedTest
    @CsvSource({
        "ES256, sig, '', ECDSA-secp256r1-SHA-256",
        "'', sig, '', ECDSA-secp256r1",
        "'', '', verify, ECDSA-secp256r1",
        "ECDH-ES+A128KW, '', '', ECDH-secp256r1",
        "'', enc, '', ECDH-secp256r1",
        "'', '', deriveBits, ECDH-secp256r1",
        // A curve mismatch, a conflict or an unknown alg leaves the key generic.
        "ES384, '', '', EC-secp256r1",
        "ES256, enc, '', EC-secp256r1",
        "'', sig, deriveKey, EC-secp256r1",
        "ECDH-SS, '', '', EC-secp256r1",
        "'', '', '', EC-secp256r1",
    })
    void ecKeysAreSigningOrAgreementKeysOnlyWhenTheJwkSaysSo(
            String alg, String use, String operation, String expected) throws Exception {
        var jwk = JsonWebKeys.jwk(JsonWebKeys.pair("secp256r1"), false);
        if (!alg.isEmpty()) {
            jwk.put("alg", alg);
        }
        if (!use.isEmpty()) {
            jwk.put("use", use);
        }
        if (!operation.isEmpty()) {
            jwk.put("key_ops", List.of(operation));
        }
        assertEquals(expected, algorithm(single(jwk)).asString());
    }

    @ParameterizedTest
    @CsvSource({
        "RS256, RSA-PKCS1-1.5-SHA-256",
        "PS256, RSA-PSS-SHA-256-MGF1-256",
        "PS384, RSA-PSS-SHA-384-MGF1-384",
        "RSA-OAEP, RSA-OAEP-SHA-1-MGF1",
        "RSA-OAEP-256, RSA-OAEP-SHA-256-MGF1",
        "RSA1_5, RSA",
        "HS256, RSA",
    })
    void rsaKeysUseTheirAlgorithmWhenItFitsTheKey(String alg, String expected) throws Exception {
        var jwk = with(JsonWebKeys.jwk(JsonWebKeys.pair("RSA"), false), "alg", alg);
        Key key = single(jwk);
        assertEquals(expected, algorithm(key).asString());
        assertEquals("2048", key.getChildren().get(KeyLength.class).asString());
    }

    @ParameterizedTest
    @CsvSource({
        "32, HS256, HMAC-SHA-256",
        "16, HS512, HMAC-SHA-512",
        "16, A128KW, AES-128-WRAP",
        "32, A256GCM, AES-256-GCM",
        "16, A128GCMKW, AES-128-GCM",
        "24, A192GCMKW, AES-192-GCM",
        "32, A256GCMKW, AES-256-GCM",
        // The name fixes the AES key size.
        "32, A128KW, ''",
        "24, A128GCMKW, ''",
        "32, A192GCMKW, ''",
        "16, A256GCMKW, ''",
        "32, A128CBC-HS256, ''",
        "32, dir, ''",
        "32, '', ''",
    })
    void secretKeysReportTheirSizeAndOnlyAnAlgorithmThatFits(int bytes, String alg, String expected)
            throws Exception {
        // Omit alg entirely for a key with no declared algorithm.
        var jwk = JsonWebKeys.secret(new byte[bytes]);
        if (!alg.isEmpty()) {
            jwk.put("alg", alg);
        }

        // Even a mismatched algorithm leaves a usable key size and format.
        var key = assertInstanceOf(SecretKey.class, single(jwk));
        assertEquals("JWK", key.getKeyFormat().orElseThrow());
        assertEquals(
                Integer.toString(bytes * 8), key.getChildren().get(KeyLength.class).asString());
        String name =
                key.getChildren().values().stream()
                        .filter(Algorithm.class::isInstance)
                        .map(INode::asString)
                        .findFirst()
                        .orElse("");
        assertEquals(expected, name);
    }

    private static List<Arguments> wrappingUsage() {
        return List.of(
                // Either hint can be omitted. A declared operation must be for key wrapping.
                arguments(Map.of(), true),
                arguments(Map.of("use", "enc"), true),
                arguments(Map.of("key_ops", List.of("unwrapKey")), true),
                arguments(Map.of("use", "enc", "key_ops", List.of("wrapKey")), true),
                arguments(Map.of("key_ops", List.of("unwrapKey", "wrapKey")), true),
                arguments(Map.of("use", "sig", "key_ops", List.of("wrapKey")), false),
                arguments(Map.of("use", "custom", "key_ops", List.of("wrapKey")), false),
                arguments(Map.of("use", "enc", "key_ops", List.of("sign")), false),
                arguments(Map.of("use", "enc", "key_ops", List.of("encrypt")), false),
                arguments(Map.of("use", "enc", "key_ops", List.of("deriveKey")), false),
                arguments(Map.of("key_ops", List.of("wrapKey", "decrypt")), false),
                arguments(Map.of("key_ops", List.of("wrapKey", "custom")), false),
                // An unreadable hint must not be treated as an omitted one.
                arguments(Collections.singletonMap("use", null), false),
                arguments(Map.of("use", 42, "key_ops", List.of("wrapKey")), false),
                arguments(Collections.singletonMap("key_ops", null), false),
                arguments(Map.of("use", "enc", "key_ops", List.of()), false),
                arguments(Map.of("key_ops", "encrypt"), false),
                arguments(Map.of("key_ops", List.of("wrapKey", "wrapKey")), false),
                arguments(Map.of("key_ops", List.of("encrypt", "encrypt")), false),
                arguments(Map.of("key_ops", List.of("wrapKey", 42)), false));
    }

    @ParameterizedTest
    @MethodSource("wrappingUsage")
    void gcmWrappingRequiresCompatibleKeyUsage(Map<String, Object> usage, boolean matches)
            throws Exception {
        // Keep the algorithm and key size fixed while varying the declared usage.
        var jwk = with(JsonWebKeys.secret(new byte[16]), "alg", "A128GCMKW");
        jwk.putAll(usage);

        // Invalid usage removes only the algorithm.
        var key = assertInstanceOf(SecretKey.class, single(jwk));
        assertEquals("JWK", key.getKeyFormat().orElseThrow());
        assertEquals("128", key.getChildren().get(KeyLength.class).asString());
        if (matches) {
            assertTrue(algorithm(key).is(KeyWrap.class));
        } else {
            assertFalse(key.getChildren().values().stream().anyMatch(Algorithm.class::isInstance));
        }
    }

    @Test
    void invalidMembersDoNotProduceKeysOrHideTheirSiblings() throws Exception {
        KeyPair rsa = JsonWebKeys.pair("RSA");
        KeyPair other = JsonWebKeys.pair("RSA");
        KeyPair ec = JsonWebKeys.pair("secp256r1");
        KeyPair ed = JsonWebKeys.pair("Ed25519");
        var full = JsonWebKeys.jwk(rsa, true);
        var otherFull = JsonWebKeys.jwk(other, true);
        var point = JsonWebKeys.jwk(ec, true);
        var seed = JsonWebKeys.jwk(ed, true);
        BigInteger n = new BigInteger(1, Base64.getUrlDecoder().decode((String) full.get("n")));
        var keys = new ArrayList<Object>();
        keys.add(Map.of("kty", "RSA"));
        keys.add(with(full, "e", "AAE"));
        keys.add(with(full, "n", JsonWebKeys.base64url(n.add(BigInteger.ONE).toByteArray())));
        keys.add(with(full, "d", otherFull.get("d")));
        keys.add(with(full, "p", otherFull.get("p")));
        keys.add(with(full, "qi", otherFull.get("qi")));
        keys.add(with(JsonWebKeys.jwk(rsa, false), "p", full.get("p")));
        keys.add(with(point, "crv", "P-384"));
        keys.add(with(point, "y", point.get("x")));
        keys.add(with(point, "x", ((String) point.get("x")).substring(4)));
        keys.add(with(point, "d", JsonWebKeys.jwk(JsonWebKeys.pair("secp256r1"), true).get("d")));
        keys.add(with(seed, "d", JsonWebKeys.jwk(JsonWebKeys.pair("Ed25519"), true).get("d")));
        keys.add(with(seed, "crv", "X25519"));
        keys.add(with(seed, "x", "not base64!"));
        keys.add(Map.of("kty", "oct", "k", ""));
        keys.add(Map.of("kty", "oct", "k", 42));
        keys.add(Map.of("kty", "ML-DSA", "pub", "AAAA"));
        keys.add(Map.of("kty", 1, "k", "AAAA"));
        keys.add(full);
        var text = JSON.writerWithDefaultPrettyPrinter().writeValueAsString(Map.of("keys", keys));
        Findings findings = detect("jwks.json", text);
        assertEquals(1, findings.nodes().size(), findings.nodes()::toString);
        var reported = assertInstanceOf(PrivateKey.class, findings.nodes().getFirst());
        assertEquals("RSA", algorithm(reported).asString());
        var location = reported.getDetectionContext();
        String line = text.lines().toList().get(location.lineNumber() - 1);
        assertEquals('{', line.charAt(location.offSet()), line);
        assertTrue(
                text.lines()
                        .skip(location.lineNumber())
                        .findFirst()
                        .orElseThrow()
                        .contains("\"kty\" : \"RSA\""));
        // Settings cannot come from the private key's lines. The invalid keys claim nothing.
        assertFalse(findings.claimed(location.lineNumber() - 1));
        assertTrue(findings.claimed(location.lineNumber()));
    }

    @Test
    void anMlDsaKeyNeedsItsParameterSetAndTheSeedOfItsPublicKey() throws Exception {
        KeyPair pair = JsonWebKeys.pair("ML-DSA-65");
        var publicKey = JsonWebKeys.jwk(pair, false);
        var key = JsonWebKeys.jwk(pair, true);
        var other = JsonWebKeys.jwk(JsonWebKeys.pair("ML-DSA-65"), true);
        var unnamed = new LinkedHashMap<>(publicKey);
        unnamed.remove("alg");
        // RFC 9964 allows only the seed as priv, although Bouncy Castle also reads expanded keys.
        byte[] expanded = ((MLDSAPrivateKey) pair.getPrivate()).getPrivateData();
        var keys =
                List.of(
                        unnamed,
                        with(publicKey, "alg", "ML-DSA-44"),
                        with(publicKey, "alg", "ES256"),
                        with(publicKey, "pub", ((String) key.get("pub")).substring(4)),
                        with(key, "priv", other.get("priv")),
                        with(key, "priv", JsonWebKeys.base64url(expanded)),
                        key);
        String text = JSON.writeValueAsString(Map.of("keys", keys));
        Findings findings = detect("jwks.json", text);
        assertEquals(1, findings.nodes().size(), findings.nodes()::toString);
        var reported = assertInstanceOf(PrivateKey.class, findings.nodes().getFirst());
        assertEquals(text.lastIndexOf('{'), reported.getDetectionContext().offSet());
        assertEquals("ML-DSA-65", algorithm(reported).asString());
        assertFalse(findings.nodes().toString().contains((String) key.get("priv")));
    }

    @Test
    void repeatedMembersAndAKtyStringAloneAreNotKeys() throws Exception {
        String key = JSON.writeValueAsString(JsonWebKeys.jwk(JsonWebKeys.pair("Ed25519"), false));
        String repeated = key.replace("{", "{\"kty\":\"oct\",");
        String text =
                """
                {"description": "set \\"kty\\": \\"RSA\\" to use RSA", "kty": "RSA"}
                %s
                """
                        .formatted(repeated);
        Findings findings = detect("config.json", text);
        assertTrue(findings.nodes().isEmpty());
        assertFalse(findings.claimed(1));
        assertFalse(findings.claimed(2));
    }

    @Test
    void nestedSetsAndJsonLinesReportEachKeyAtItsObject() throws Exception {
        var ec = JsonWebKeys.jwk(JsonWebKeys.pair("secp384r1"), false);
        var ed = JsonWebKeys.jwk(JsonWebKeys.pair("Ed25519"), false);
        var secret = JsonWebKeys.secret(new byte[32]);
        String text =
                JSON.writeValueAsString(Map.of("settings", Map.of("signingKey", secret)))
                        + "\n"
                        + JSON.writeValueAsString(Map.of("keys", List.of(ec, ed)))
                        + "\n"
                        + "not json {\n"
                        + JSON.writeValueAsString(ed)
                        + "\n";
        Findings findings = detect("keys.jsonl", text);
        List<INode> nodes = findings.nodes();
        assertEquals(4, nodes.size(), nodes::toString);
        var lines = text.lines().toList();
        var expected =
                List.of(
                        lines.get(0).indexOf("{\"kty\""),
                        lines.get(1).indexOf("{\"kty\":\"EC\""),
                        lines.get(1).indexOf("{\"kty\":\"OKP\""),
                        0);
        var rows = List.of(1, 2, 2, 4);
        for (int i = 0; i < nodes.size(); i++) {
            var location = ((Key) nodes.get(i)).getDetectionContext();
            assertEquals(rows.get(i), location.lineNumber(), "key " + i);
            assertEquals(expected.get(i), location.offSet(), "key " + i);
        }
        assertFalse(findings.claimed(3));
    }

    @Test
    void aBraceInsideAFailedStringCanStillStartAKey() throws Exception {
        String key = "{\"kty\":\"oct\",\"k\":\"AAAA\"}";
        String code = "const sep = '{\"'; const jwk = " + key + ";";
        String broken =
                "{\"keys\":["
                        + key
                        + ",{\"kty\":\"oct\",\"k\":\"BBBB},"
                        + key.replace("AAAA", "CCCC")
                        + ","
                        + key.replace("AAAA", "DDDD")
                        + "]}";
        assertEquals(1, detect("keys.js", code).nodes().size());
        // A brace inside the unterminated string still starts the next key.
        assertEquals(3, detect("keys.json", broken).nodes().size());
    }

    @Test
    void largeOrSlowRsaParametersAreRejectedBeforeAnExpensiveCheck() throws Exception {
        var jwk = JsonWebKeys.jwk(JsonWebKeys.pair("RSA"), true);
        BigInteger n = new BigInteger(1, Base64.getUrlDecoder().decode((String) jwk.get("n")));
        var huge = BigInteger.ONE.shiftLeft(8192).add(BigInteger.valueOf(0x1d));
        var oversized = with(jwk, "n", JsonWebKeys.base64url(huge.toByteArray()));
        // An exponent as long as n would make checking d as costly as decrypting.
        var slow = new LinkedHashMap<>(jwk);
        slow.keySet().removeAll(List.of("p", "q", "dp", "dq", "qi"));
        slow.put("e", JsonWebKeys.base64url(n.subtract(BigInteger.TWO).toByteArray()));
        long start = System.nanoTime();
        assertTrue(
                detect("keys.json", JSON.writeValueAsString(List.of(oversized, slow)))
                        .nodes()
                        .isEmpty());
        assertTrue(System.nanoTime() - start < 1_000_000_000L);
    }

    @Test
    void anRsaKeyWithOtherPrimesIsCheckedByItsExponents() throws Exception {
        var jwk = JsonWebKeys.jwk(JsonWebKeys.pair("RSA"), true);
        var other = JsonWebKeys.jwk(JsonWebKeys.pair("RSA"), true);
        var oth = List.of(Map.of("r", "AQAB", "d", "AQAB", "t", "AQAB"));
        // Bouncy Castle cannot check oth, so the reported size relies on n, e and d alone.
        assertInstanceOf(PrivateKey.class, single(with(jwk, "oth", oth, "p", other.get("p"))));
        assertTrue(
                detect(
                                "k.json",
                                JSON.writeValueAsString(with(jwk, "oth", oth, "d", other.get("d"))))
                        .nodes()
                        .isEmpty());
    }

    @Test
    void credentialsBesideAMinifiedJwkAreStillReported() throws Exception {
        // Synthetic values, assembled at runtime so the source holds no token-shaped literal.
        String token = "ghp" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
        var publicKey = JsonWebKeys.jwk(JsonWebKeys.pair("Ed25519"), false);
        var secret = JsonWebKeys.secret(token.getBytes(StandardCharsets.US_ASCII));
        String text =
                JSON.writeValueAsString(
                                Map.of(
                                        "client_secret",
                                        token,
                                        "jwks",
                                        Map.of("keys", List.of(publicKey))))
                        + "\n"
                        + JSON.writeValueAsString(secret).replace("}", ",\"x\":\"" + token + "\"}")
                        + "\n\"é\" "
                        + JSON.writeValueAsString(secret).replace("}", ",\"x\":\"" + token + "\"}")
                        + "\n";
        Findings findings = scan("client.json", text);
        var credentials =
                findings.nodes().stream()
                        .filter(Credential.class::isInstance)
                        .map(node ->
                                node.asString()
                                        + ":"
                                        + ((Credential) node).getDetectionContext().lineNumber())
                        .toList();
        // The token beside the public key counts. Those inside the secret keys do not, even
        // after a multibyte character shifts the byte offsets.
        assertEquals(List.of("github-pat:1"), credentials);
        assertEquals(3, findings.nodes().stream().filter(Key.class::isInstance).count());
    }

    @Test
    void malformedAndDeeplyNestedJsonIsReadInLinearTime() throws Exception {
        String key = JSON.writeValueAsString(JsonWebKeys.jwk(JsonWebKeys.pair("Ed25519"), false));
        String text =
                "{".repeat(200_000)
                        + "\n"
                        + "{\"kty\": \"oct\", ".repeat(20_000)
                        + "\n"
                        + key
                        + "\n";
        long start = System.nanoTime();
        Findings findings = detect("huge.json", text);
        assertTrue(System.nanoTime() - start < 5_000_000_000L, "JSON parsing is not linear");
        assertEquals(1, findings.nodes().size());
        assertEquals(3, ((Key) findings.nodes().getFirst()).getDetectionContext().lineNumber());
    }

    @Test
    void privateAndSecretValuesStayOutOfTheFindings() throws Exception {
        var pair = JsonWebKeys.pair("RSA");
        var jwk = with(JsonWebKeys.jwk(pair, true), "kid", "rotation-key", "alg", "RS256");
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        var secret = with(JsonWebKeys.secret(bytes), "alg", "HS256");
        Findings findings =
                detect("jwks.json", JSON.writeValueAsString(Map.of("keys", List.of(jwk, secret))));
        assertEquals(2, findings.nodes().size());
        String dump =
                findings.nodes().toString()
                        + findings.nodes().stream()
                                .flatMap(node -> node.getChildren().values().stream())
                                .map(INode::asString)
                                .toList();
        for (String value :
                List.of((String) jwk.get("d"), (String) jwk.get("p"), (String) secret.get("k"))) {
            assertFalse(dump.contains(value));
        }
    }
}
