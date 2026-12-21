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
package org.pqca.scan.file.detect.mapping;

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.utils.DetectionLocation;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.asn1.x9.X9ECPoint;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.junit.jupiter.api.Test;

class AlgorithmIdentifiersTest {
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
            IAlgorithm key = AlgorithmIdentifiers.keyAlgorithm(id(oid), LOCATION).orElseThrow();
            assertEquals(name, key.asString(), oid);
            assertEquals(oid, oid(key));
            assertTrue(AlgorithmIdentifiers.signatureAlgorithm(id(oid), LOCATION).isEmpty());
        });
    }

    @Test
    void rsaPssKeysAndIssuerSignaturesUseTheSameAlgorithm() {
        String oid = "1.2.840.113549.1.1.10";
        IAlgorithm key = AlgorithmIdentifiers.keyAlgorithm(id(oid), LOCATION).orElseThrow();
        Algorithm signature =
                AlgorithmIdentifiers.signatureAlgorithm(id(oid), LOCATION).orElseThrow();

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
        IAlgorithm key = AlgorithmIdentifiers.keyAlgorithm(decoded, LOCATION).orElseThrow();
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
            IAlgorithm key = AlgorithmIdentifiers.keyAlgorithm(id, LOCATION).orElseThrow();
            assertEquals("EC", key.asString());
            assertTrue(key.hasChildOfType(EllipticCurve.class).isEmpty());
        }
    }

    @Test
    void slhDsaKeysAndSignaturesKeepTheirParameterSetAndOid() {
        String oid = "2.16.840.1.101.3.4.3.20";
        IAlgorithm key = AlgorithmIdentifiers.keyAlgorithm(id(oid), LOCATION).orElseThrow();
        assertEquals("SLH-DSA-SHA2-128s", key.asString());
        assertEquals(oid, oid(key));

        Algorithm signature =
                AlgorithmIdentifiers.signatureAlgorithm(id("2.16.840.1.101.3.4.3.31"), LOCATION)
                        .orElseThrow();
        assertEquals("SLH-DSA-SHAKE-256f", signature.asString());
        assertTrue(signature.is(Signature.class));
    }

    @Test
    void preHashSignaturesNameTheirDigest() {
        Algorithm slhDsa =
                AlgorithmIdentifiers.signatureAlgorithm(id("2.16.840.1.101.3.4.3.35"), LOCATION)
                        .orElseThrow();
        assertEquals("HashSLH-DSA-SHA2-128s-SHA-256", slhDsa.asString());
        assertEquals("2.16.840.1.101.3.4.3.35", oid(slhDsa));

        Algorithm mlDsa =
                AlgorithmIdentifiers.signatureAlgorithm(id("2.16.840.1.101.3.4.3.32"), LOCATION)
                        .orElseThrow();
        assertEquals("HashML-DSA-44-SHA-512", mlDsa.asString());
    }

    @Test
    void anUnassignedIdentifierIsNotGuessed() {
        // The generic mapper keeps an unknown name as is, and no signature is invented for it.
        String oid = "2.16.840.1.101.3.4.3.47";
        IAlgorithm key = AlgorithmIdentifiers.keyAlgorithm(id(oid), LOCATION).orElseThrow();
        assertEquals(oid, key.asString());
        assertEquals(oid, oid(key));
        assertTrue(AlgorithmIdentifiers.signatureAlgorithm(id(oid), LOCATION).isEmpty());
    }

    @Test
    void anUnmodeledSignatureKeepsItsRegisteredNameAndOid() {
        String oid = "1.2.156.10197.1.501";
        Algorithm signature =
                AlgorithmIdentifiers.signatureAlgorithm(id(oid), LOCATION).orElseThrow();
        assertEquals("SM3WITHSM2", signature.asString());
        assertTrue(signature.is(Signature.class));
        assertEquals(oid, oid(signature));
    }

    @Test
    void classicalSignaturesAreNamedThroughBouncyCastle() {
        Algorithm rsa =
                AlgorithmIdentifiers.signatureAlgorithm(id("1.2.840.113549.1.1.11"), LOCATION)
                        .orElseThrow();
        assertEquals("RSA-PKCS1-1.5-SHA-256", rsa.asString());
        assertEquals("1.2.840.113549.1.1.11", oid(rsa));

        Algorithm dsa =
                AlgorithmIdentifiers.signatureAlgorithm(id("2.16.840.1.101.3.4.3.2"), LOCATION)
                        .orElseThrow();
        assertEquals("DSA-SHA-256", dsa.asString());
    }

    private static AlgorithmIdentifier id(String oid) {
        return new AlgorithmIdentifier(new ASN1ObjectIdentifier(oid));
    }

    private static String oid(INode node) {
        return node.hasChildOfType(Oid.class).orElseThrow().asString();
    }
}
