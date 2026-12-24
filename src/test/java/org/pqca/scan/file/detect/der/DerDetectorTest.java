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

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.scan.file.detect.DetectorTestSupport.*;

import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.List;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.sec.ECPrivateKey;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.crypto.agreement.DHStandardGroups;
import org.junit.jupiter.api.Test;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.detect.FindingLocation;

class DerDetectorTest {
    @Test
    void wholeFileDerHasPathOnlyEvidenceAndTheSameValueAsPem() {
        Findings der = detect(new DerDetector(), FileContent.ofBytes("keys/a.der", EC_PUBLIC_KEY));
        PublicKey key = (PublicKey) der.nodes().getFirst();
        assertNull(key.getDetectionContext().lineNumber());
        assertArrayEquals(EC_PUBLIC_KEY, key.getPublicKeyContent().orElseThrow());
        assertTrue(der.claimed(1));
    }

    @Test
    void embeddedPkcs1PublicKeyKeepsTheFieldLocationWhenWrappedAsSpki() throws Exception {
        // Supply the bare RSA key as a decoded field.
        byte[] spki =
                KeyPairGenerator.getInstance("RSA").generateKeyPair().getPublic().getEncoded();
        byte[] pkcs1 = SubjectPublicKeyInfo.getInstance(spki).getPublicKeyData().getOctets();
        var file =
                FileContent.ofText(
                        "keys.yaml", "data:\n  key: " + Base64.getEncoder().encodeToString(pkcs1));
        var embedded = file.embedded(pkcs1, FindingLocation.line(2).atColumn(7));

        // The key value is normalized, while evidence still points to the enclosing field.
        var findings = detect(new DerDetector(), embedded);
        var key = assertInstanceOf(PublicKey.class, findings.nodes().getFirst());
        assertArrayEquals(spki, key.getPublicKeyContent().orElseThrow());
        assertEquals("keys.yaml", key.getDetectionContext().filePath());
        assertEquals(2, key.getDetectionContext().lineNumber());
        assertEquals(7, key.getDetectionContext().offSet());
        assertTrue(findings.claimed(1));
    }

    @Test
    void dsaKeysWithInheritedOrMalformedParametersKeepTheirAlgorithmWithoutASize()
            throws Exception {
        // A DSA certificate may inherit p, q and g. The public value y never gives the key size.
        for (AlgorithmIdentifier id :
                List.of(
                        new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa),
                        new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa, new DERSequence()))) {
            byte[] der = new SubjectPublicKeyInfo(id, new ASN1Integer(17)).getEncoded();
            PublicKey key =
                    (PublicKey)
                            detect(new DerDetector(), FileContent.ofBytes("dsa.pub", der))
                                    .nodes()
                                    .getFirst();
            assertEquals("DSA", key.getName());
            assertTrue(key.hasChildOfType(KeyLength.class).isEmpty());
        }
    }

    @Test
    void unrelatedDerIsIgnored() {
        // DigestInfo pairs an identifier with an octet string, like an encrypted key.
        byte[] digestInfo =
                Base64.getDecoder().decode("MCEwCQYFKw4DAhoFAAQUEfatjsUqKYSrqv18O1FlA3hcIHI=");
        assertEquals(
                List.of(),
                detect(new DerDetector(), FileContent.ofBytes("sig.bin", digestInfo)).nodes());
        assertFalse(
                detect(new DerDetector(), FileContent.ofBytes("sig.bin", digestInfo)).claimed(1));
        assertEquals(
                List.of(),
                detect(new DerDetector(), FileContent.ofBytes("x", new byte[] {0x30, 0x00}))
                        .nodes());
    }

    @Test
    void integerPairsAndMalformedPkcs1KeysAreNotClaimed() throws Exception {
        // Start with a valid RSA structure so individual fields can be varied in isolation.
        var rsa = KeyPairGenerator.getInstance("RSA").generateKeyPair();
        var info = PrivateKeyInfo.getInstance(rsa.getPrivate().getEncoded());
        var fields = ASN1Sequence.getInstance(info.parsePrivateKey()).toArray();
        var modulus = (ASN1Integer) fields[1];

        // Signatures and DH parameters can also consist of two positive integers.
        assertIgnored(new DERSequence(ASN1Integer.FIVE, ASN1Integer.THREE));
        var large = new ASN1Integer(modulus.getValue().subtract(BigInteger.TWO));
        assertIgnored(new DERSequence(modulus, large));
        var prime = new ASN1Integer(DHStandardGroups.rfc7919_ffdhe2048.getP());
        assertIgnored(new DERSequence(prime, ASN1Integer.FIVE));
        assertIgnored(new DERSequence(modulus, ASN1Integer.ONE));
        assertIgnored(new DERSequence(modulus, ASN1Integer.TWO));
        assertIgnored(new DERSequence(new ASN1Integer(modulus.getValue().negate()), fields[2]));

        fields[0] = ASN1Integer.ONE; // Multi-prime version without otherPrimeInfos.
        assertIgnored(new DERSequence(fields));
        var multi = java.util.Arrays.copyOf(fields, 10);
        multi[9] = new DERSequence();
        assertIgnored(new DERSequence(multi));
        multi[9] = new DERSequence(new DERSequence(ASN1Integer.ONE, ASN1Integer.TWO));
        assertIgnored(new DERSequence(multi));

        // A two-prime key still needs a positive coefficient.
        fields[0] = ASN1Integer.ZERO;
        fields[8] = ASN1Integer.ZERO;
        assertIgnored(new DERSequence(fields));
    }

    @Test
    void sec1RequiresVersionOneAndACurveButThePublicPointIsOptional() throws Exception {
        // A standalone key can omit its public point when the curve is present.
        var curve = X9ObjectIdentifiers.prime256v1;
        var key = new ECPrivateKey(256, BigInteger.ONE, curve);
        var findings = detect(new DerDetector(), FileContent.ofBytes("key", key.getEncoded()));
        assertTrue(findings.claimed(1));
        assertInstanceOf(PrivateKey.class, findings.nodes().getFirst());

        // Reject missing or malformed curve parameters and invalid scalar encodings.
        assertIgnored(new ECPrivateKey(256, BigInteger.ONE));
        assertIgnored(new ECPrivateKey(256, BigInteger.ZERO, curve));
        assertIgnored(new ECPrivateKey(8, BigInteger.ONE, curve));
        assertIgnored(new ECPrivateKey(256, BigInteger.ONE, ASN1Integer.ONE));

        // Check the version and the type of the optional public point independently.
        var parameters = new DERTaggedObject(0, curve);
        assertIgnored(
                new DERSequence(
                        new ASN1Encodable[] {ASN1Integer.ZERO, key.getPrivateKey(), parameters}));
        assertIgnored(
                new DERSequence(
                        new ASN1Encodable[] {
                            ASN1Integer.ONE,
                            key.getPrivateKey(),
                            parameters,
                            new DERTaggedObject(1, ASN1Integer.ONE)
                        }));
    }

    private static void assertIgnored(ASN1Encodable object) throws Exception {
        Findings findings =
                detect(
                        new DerDetector(),
                        FileContent.ofBytes("invalid.der", object.toASN1Primitive().getEncoded()));
        assertTrue(findings.nodes().isEmpty());
        assertFalse(findings.claimed(1));
    }
}
