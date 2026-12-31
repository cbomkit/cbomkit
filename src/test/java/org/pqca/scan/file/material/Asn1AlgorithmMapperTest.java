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

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MaskGenerationFunction;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.utils.DetectionLocation;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ECPoint;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class Asn1AlgorithmMapperTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("etc/cert.pem", 1);

    @Test
    void keyOnlyIdentifiersKeepTheirOidAndDoNotBecomeIssuerSignatures() {
        // Cover key identifiers that have no corresponding signature scheme.
        Map<String, String> names =
                Map.of(
                        "1.2.840.10040.4.1", "DSA",
                        "1.2.840.10046.2.1", "FFDH",
                        "1.2.840.113549.1.3.1", "FFDH",
                        "1.3.132.1.12", "ECDH",
                        "2.5.8.1.1", "RSA");

        // Check both lookups against the same encoded identifier.
        names.forEach((oid, name) -> {
            IAlgorithm key = Asn1AlgorithmMapper.keyAlgorithm(id(oid), LOCATION).orElseThrow();
            assertEquals(name, key.asString(), oid);
            assertEquals(oid, oid(key));
            assertTrue(Asn1AlgorithmMapper.signatureAlgorithm(id(oid), LOCATION).isEmpty());
        });
    }

    @Test
    void rsaPssKeysAndIssuerSignaturesUseTheSameAlgorithm() {
        String oid = "1.2.840.113549.1.1.10";
        IAlgorithm key = Asn1AlgorithmMapper.keyAlgorithm(id(oid), LOCATION).orElseThrow();
        Algorithm signature =
                Asn1AlgorithmMapper.signatureAlgorithm(id(oid), LOCATION).orElseThrow();

        assertEquals("RSA-PSS", key.asString());
        assertTrue(key.is(ProbabilisticSignatureScheme.class));
        assertEquals(key.asString(), signature.asString());
        assertTrue(signature.is(ProbabilisticSignatureScheme.class));
        assertEquals(oid, oid(key));
        assertEquals(oid, oid(signature));
    }

    @Test
    void explicitP384IsRecognizedWithACompressedGeneratorAndNoSeedOrCofactor() throws Exception {
        // Vary the encoding of the generator without changing the curve.
        X9ECParameters p384 = ECNamedCurveTable.getByName("secp384r1");
        X9ECParameters explicit =
                new X9ECParameters(p384.getCurve(), new X9ECPoint(p384.getG(), true), p384.getN());
        AlgorithmIdentifier id =
                new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, explicit);

        // Resolve the parameters after an ASN.1 round trip.
        AlgorithmIdentifier decoded = AlgorithmIdentifier.getInstance(id.getEncoded());
        IAlgorithm key = Asn1AlgorithmMapper.keyAlgorithm(decoded, LOCATION).orElseThrow();
        assertEquals("EC-secp384r1", key.asString());
        assertEquals("secp384r1", key.hasChildOfType(EllipticCurve.class).orElseThrow().asString());
    }

    @Test
    void unmatchedOrMalformedParametersLeaveTheCurveUnknown() {
        // Change the generator and order independently of the curve equation.
        X9ECParameters p256 = ECNamedCurveTable.getByName("secp256r1");
        X9ECParameters otherGenerator =
                new X9ECParameters(
                        p256.getCurve(), new X9ECPoint(p256.getG().twice(), false), p256.getN());
        X9ECParameters otherOrder =
                new X9ECParameters(
                        p256.getCurve(), p256.getBaseEntry(), p256.getN().subtract(BigInteger.ONE));

        // Keep the generic EC classification when the parameters cannot identify a named curve.
        for (var parameters : List.of(otherGenerator, otherOrder, new DERSequence())) {
            AlgorithmIdentifier id =
                    new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, parameters);
            IAlgorithm key = Asn1AlgorithmMapper.keyAlgorithm(id, LOCATION).orElseThrow();
            assertEquals("EC", key.asString());
            assertTrue(key.hasChildOfType(EllipticCurve.class).isEmpty());
        }
    }

    @Test
    void slhDsaKeysAndSignaturesKeepTheirParameterSetAndOid() {
        String oid = "2.16.840.1.101.3.4.3.20";
        IAlgorithm key = Asn1AlgorithmMapper.keyAlgorithm(id(oid), LOCATION).orElseThrow();
        assertEquals("SLH-DSA-SHA2-128s", key.asString());
        assertEquals(oid, oid(key));

        Algorithm signature =
                Asn1AlgorithmMapper.signatureAlgorithm(id("2.16.840.1.101.3.4.3.31"), LOCATION)
                        .orElseThrow();
        assertEquals("SLH-DSA-SHAKE-256f", signature.asString());
        assertTrue(signature.is(Signature.class));
    }

    @Test
    void preHashSignaturesNameTheirDigest() {
        Algorithm slhDsa =
                Asn1AlgorithmMapper.signatureAlgorithm(id("2.16.840.1.101.3.4.3.35"), LOCATION)
                        .orElseThrow();
        assertEquals("HashSLH-DSA-SHA2-128s-SHA-256", slhDsa.asString());
        assertEquals("2.16.840.1.101.3.4.3.35", oid(slhDsa));

        Algorithm mlDsa =
                Asn1AlgorithmMapper.signatureAlgorithm(id("2.16.840.1.101.3.4.3.32"), LOCATION)
                        .orElseThrow();
        assertEquals("HashML-DSA-44-SHA-512", mlDsa.asString());
    }

    @Test
    void anUnassignedIdentifierIsNotGuessed() {
        // The generic mapper keeps an unknown name as is, and no signature is invented for it.
        String oid = "2.16.840.1.101.3.4.3.47";
        IAlgorithm key = Asn1AlgorithmMapper.keyAlgorithm(id(oid), LOCATION).orElseThrow();
        assertEquals(oid, key.asString());
        assertEquals(oid, oid(key));
        assertTrue(Asn1AlgorithmMapper.signatureAlgorithm(id(oid), LOCATION).isEmpty());
    }

    @Test
    void anUnmodeledSignatureKeepsItsRegisteredNameAndOid() {
        String oid = "1.2.643.7.1.1.3.2";
        Algorithm signature = signature(id(oid));
        assertEquals("GOST3411WITHECGOST3410-2012-256", signature.asString());
        assertTrue(signature.is(Signature.class));
        assertEquals(oid, oid(signature));
    }

    @Test
    void sm2SignaturesDeclareSm3() {
        String oid = "1.2.156.10197.1.501";
        Algorithm signature = signature(id(oid));
        assertEquals("SM2", signature.asString());
        assertTrue(signature.is(Signature.class));
        assertEquals("SM3", signature.hasChildOfType(MessageDigest.class).orElseThrow().asString());
        assertEquals(oid, oid(signature));
    }

    @Test
    void classicalSignaturesAreNamedThroughBouncyCastle() {
        Algorithm rsa =
                Asn1AlgorithmMapper.signatureAlgorithm(id("1.2.840.113549.1.1.11"), LOCATION)
                        .orElseThrow();
        assertEquals("RSA-PKCS1-1.5-SHA-256", rsa.asString());
        assertEquals("1.2.840.113549.1.1.11", oid(rsa));

        Algorithm dsa =
                Asn1AlgorithmMapper.signatureAlgorithm(id("2.16.840.1.101.3.4.3.2"), LOCATION)
                        .orElseThrow();
        assertEquals("DSA-SHA-256", dsa.asString());
    }

    @ParameterizedTest
    @CsvSource({
        "2.16.840.1.101.3.4.2.6, SHA-512/256",
        "2.16.840.1.101.3.4.2.12, SHAKE256",
        "1.2.156.10197.1.401, SM3",
        "1.3.36.3.2.1, RIPEMD-160",
    })
    void digestsAreTypedAndKeepTheirOid(String oid, String expected) {
        Algorithm digest = Asn1AlgorithmMapper.digestAlgorithm(id(oid), LOCATION);
        assertEquals(expected, digest.asString());
        assertNotEquals(Algorithm.class, digest.getClass());
        assertEquals(oid, oid(digest));
        assertEquals(LOCATION, digest.getDetectionContext());
    }

    @Test
    void anUnknownDigestKeepsItsOid() {
        Algorithm digest = Asn1AlgorithmMapper.digestAlgorithm(id("1.2.3.4"), LOCATION);
        assertEquals("1.2.3.4", digest.asString());
        assertEquals("1.2.3.4", oid(digest));
    }

    @Test
    void ripemdStaysOnTheRsaSignature() {
        Algorithm rsa = signature(id("1.3.36.3.3.1.2"));
        assertEquals("RSA-PKCS1-1.5-RIPEMD-160", rsa.asString());
        assertEquals("1.3.36.3.3.1.2", oid(rsa));
    }

    @Test
    void pssKeepsEachDeclaredParameter() {
        // Use a different hash for the mask to show that it does not replace the signing hash.
        var mask =
                new AlgorithmIdentifier(
                        PKCSObjectIdentifiers.id_mgf1, id(NISTObjectIdentifiers.id_sha512.getId()));
        Algorithm pss = signature(pss(NISTObjectIdentifiers.id_sha256.getId(), mask, 32));
        assertEquals("RSA-PSS-SHA-256-MGF1-256", pss.asString());
        var mgf1 = pss.hasChildOfType(MaskGenerationFunction.class).orElseThrow();
        assertEquals("SHA-512", mgf1.hasChildOfType(MessageDigest.class).orElseThrow().asString());
        assertEquals(PKCSObjectIdentifiers.id_RSASSA_PSS.getId(), oid(pss));
    }

    @Test
    void anEmptyPssSequenceDeclaresTheRfc4055Defaults() {
        var id = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS, new DERSequence());
        assertEquals("RSA-PSS-SHA-1-MGF1-160", signature(id).asString());
    }

    @Test
    void absentOrMalformedPssParametersLeaveTheHashUnknown() {
        // The content digest of a CMS signer must not fill the gap either.
        var content = id(NISTObjectIdentifiers.id_sha512.getId());
        for (var parameters :
                Arrays.asList(
                        null,
                        DERNull.INSTANCE,
                        new ASN1Integer(1),
                        new DERSequence(new ASN1Integer(1)),
                        new DERSequence(new DERTaggedObject(9, new ASN1Integer(1))))) {
            var id = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_RSASSA_PSS, parameters);
            Algorithm cms = Asn1AlgorithmMapper.cmsSignatureAlgorithm(id, content, LOCATION);
            for (Algorithm pss : List.of(signature(id), cms)) {
                assertEquals("RSA-PSS", pss.asString());
                assertTrue(pss.hasChildOfType(MessageDigest.class).isEmpty());
                assertEquals(PKCSObjectIdentifiers.id_RSASSA_PSS.getId(), oid(pss));
            }
        }
    }

    @Test
    void unresolvedPssParametersDoNotHideTheOthers() {
        // Neither the hash nor the mask is registered, and the salt length is out of range.
        Algorithm unknown = signature(pss("1.2.3.4", id("1.2.3.5"), -1));
        assertEquals("RSA-PSS", unknown.asString());
        assertEquals(
                "1.2.3.4", unknown.hasChildOfType(MessageDigest.class).orElseThrow().asString());

        // MGF1 without its hash is still MGF1.
        var mask = new AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1);
        Algorithm known = signature(pss(NISTObjectIdentifiers.id_sha384.getId(), mask, 48));
        assertEquals("RSA-PSS-SHA-384-MGF1-384", known.asString());
    }

    @Test
    void aRestrictedPssKeyNamesItsHashButNotTheMinimumSalt() {
        var mask =
                new AlgorithmIdentifier(
                        PKCSObjectIdentifiers.id_mgf1, id(NISTObjectIdentifiers.id_sha256.getId()));
        var id = pss(NISTObjectIdentifiers.id_sha256.getId(), mask, 32);
        IAlgorithm key = Asn1AlgorithmMapper.keyAlgorithm(id, LOCATION).orElseThrow();
        assertEquals("RSA-PSS-SHA-256", key.asString());
    }

    @Test
    void ecKeysUseTheirNamedCurveAndStayGenericWhenItIsUnknown() {
        // Both identifiers carry the curve as a parameter.
        var p256 = new ASN1ObjectIdentifier("1.2.840.10045.3.1.7");
        var unknown = new ASN1ObjectIdentifier("1.2.3.4");
        for (var entry : Map.of("1.2.840.10045.2.1", "EC", "1.3.132.1.12", "ECDH").entrySet()) {
            var oid = new ASN1ObjectIdentifier(entry.getKey());
            var named = new AlgorithmIdentifier(oid, p256);
            var other = new AlgorithmIdentifier(oid, unknown);
            IAlgorithm key = Asn1AlgorithmMapper.keyAlgorithm(named, LOCATION).orElseThrow();
            assertEquals(entry.getValue() + "-secp256r1", key.asString());
            assertEquals(entry.getKey(), oid(key));
            assertEquals(
                    entry.getValue(),
                    Asn1AlgorithmMapper.keyAlgorithm(other, LOCATION).orElseThrow().asString());
        }
    }

    private static Algorithm signature(AlgorithmIdentifier id) {
        return Asn1AlgorithmMapper.signatureAlgorithm(id, LOCATION).orElseThrow();
    }

    private static AlgorithmIdentifier pss(String hash, AlgorithmIdentifier mask, int salt) {
        return new AlgorithmIdentifier(
                PKCSObjectIdentifiers.id_RSASSA_PSS,
                new RSASSAPSSparams(id(hash), mask, new ASN1Integer(salt), new ASN1Integer(1)));
    }

    private static AlgorithmIdentifier id(String oid) {
        return new AlgorithmIdentifier(new ASN1ObjectIdentifier(oid));
    }

    private static String oid(INode node) {
        return node.hasChildOfType(Oid.class).orElseThrow().asString();
    }
}
