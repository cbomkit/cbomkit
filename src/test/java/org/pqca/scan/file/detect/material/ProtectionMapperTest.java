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
package org.pqca.scan.file.detect.material;

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Set;
import java.util.stream.Collectors;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.misc.MiscObjectIdentifiers;
import org.bouncycastle.asn1.misc.ScryptParams;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.EncryptionScheme;
import org.bouncycastle.asn1.pkcs.KeyDerivationFunc;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCS12PBEParams;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.junit.jupiter.api.Test;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenSshCipher;
import org.pqca.scan.file.detect.material.DecodedMaterial.PemCipher;
import org.pqca.scan.file.detect.material.DecodedMaterial.Pkcs8Scheme;
import org.pqca.scan.file.detect.material.DecodedMaterial.Protection;

class ProtectionMapperTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("k.pem", 1);
    private static final byte[] SALT = new byte[8];

    @Test
    void pbes2NamesItsKdfAndCipherWithTheirOids() {
        // Combine a known derivation function and cipher in one envelope.
        Algorithm scheme =
                algorithm(
                        pbes2(
                                pbkdf2(PKCSObjectIdentifiers.id_hmacWithSHA256),
                                NISTObjectIdentifiers.id_aes256_CBC));

        // Check the scheme name and the identifiers retained on its parts.
        assertEquals("PBES2-AES-256-CBC", scheme.asString());
        assertEquals(PKCSObjectIdentifiers.id_PBES2.getId(), oid(scheme));
        assertEquals(Set.of("PBKDF2-HMAC-SHA-256", "AES-256-CBC"), algorithms(scheme));
        for (INode child : scheme.getChildren().values()) {
            if (child instanceof Algorithm part) {
                assertNotNull(part.getChildren().get(Oid.class), part::asString);
            }
        }
    }

    @Test
    void pbkdf2WithoutAPrfUsesHmacSha1AndScryptIsNamed() {
        // An omitted PRF selects the PBKDF2 default.
        KeyDerivationFunc defaultPrf =
                new KeyDerivationFunc(
                        PKCSObjectIdentifiers.id_PBKDF2, new PBKDF2Params(SALT, 2048));
        assertEquals(
                Set.of("PBKDF2-HMAC-SHA-1", "AES-128-GCM"),
                algorithms(algorithm(pbes2(defaultPrf, NISTObjectIdentifiers.id_aes128_GCM))));

        // A different derivation function must keep its own identity.
        KeyDerivationFunc scrypt =
                new KeyDerivationFunc(
                        MiscObjectIdentifiers.id_scrypt, new ScryptParams(SALT, 16384, 8, 1));
        assertTrue(
                algorithms(algorithm(pbes2(scrypt, NISTObjectIdentifiers.id_aes256_CBC)))
                        .contains("scrypt"));
    }

    @Test
    void pbes1AndPkcs12SchemesNameTheirCipher() {
        Algorithm pbes1 =
                algorithm(
                        new Pkcs8Scheme(
                                new AlgorithmIdentifier(
                                        PKCSObjectIdentifiers.pbeWithMD5AndDES_CBC,
                                        new PKCS12PBEParams(SALT, 2048))));

        assertEquals("PBES1-DES-56-MD5", pbes1.asString());

        Algorithm pkcs12 =
                algorithm(
                        new Pkcs8Scheme(
                                new AlgorithmIdentifier(
                                        PKCSObjectIdentifiers.pbeWithSHAAnd40BitRC2_CBC,
                                        new PKCS12PBEParams(SALT, 2048))));

        assertEquals(Set.of("RC2-40-CBC", "SHA-1"), algorithms(pkcs12));
        assertEquals(PKCSObjectIdentifiers.pbeWithSHAAnd40BitRC2_CBC.getId(), oid(pkcs12));
    }

    @Test
    void legacyPemAndOpenSshCiphersMatchTheirOpenSslNames() {
        assertEquals("AES-256-CBC", algorithm(new PemCipher("AES-256-CBC")).asString());
        assertEquals("3DES-168-CBC", algorithm(new PemCipher("DES-EDE3-CBC")).asString());
        assertEquals(
                "AES-256-CTR",
                algorithm(new OpenSshCipher("aes256-ctr", "bcrypt", 16L)).asString());
        assertEquals(
                "ChaCha20-Poly1305",
                algorithm(new OpenSshCipher("chacha20-poly1305@openssh.com", "bcrypt", 16L))
                        .asString());

        // The 3DES of an OpenSSH container is the cipher a DEK-Info header names the same way.
        assertEquals(
                algorithm(new PemCipher("DES-EDE3-CBC")).asString(),
                algorithm(new OpenSshCipher("3des-cbc", "bcrypt", 16L)).asString());
    }

    @Test
    void onlyBcryptReportsAKdfEvenWhenItsRoundsAreUnknown() {
        // Missing rounds should leave the bcrypt dependency intact.
        SecuredBy bcrypt =
                ProtectionMapper.securedBy(
                        new OpenSshCipher("aes256-ctr", "bcrypt", null), LOCATION);
        assertEquals("bcrypt_pbkdf", bcrypt.getKdf().orElseThrow().asString());

        // An unfamiliar KDF must not acquire a bcrypt dependency.
        SecuredBy other =
                ProtectionMapper.securedBy(
                        new OpenSshCipher("aes256-ctr", "other", null), LOCATION);
        assertEquals("AES-256-CTR", other.getAlgorithm().orElseThrow().asString());
        assertTrue(other.getKdf().isEmpty());
    }

    @Test
    void unknownSchemesAndCiphersKeepTheirNameWithoutParameters() {
        // The envelope supplies only an OID for an unknown scheme.
        Algorithm scheme =
                algorithm(
                        new Pkcs8Scheme(
                                new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.2.3.4"))));
        assertEquals("1.2.3.4", scheme.asString());
        assertEquals("1.2.3.4", oid(scheme));
        assertTrue(scheme.is(Unknown.class));

        // Named ciphers should retain their source names across both formats.
        Algorithm ssh = algorithm(new OpenSshCipher("rijndael-cbc@lysator.liu.se", "bcrypt", 16L));
        assertEquals("rijndael-cbc@lysator.liu.se", ssh.asString());
        assertTrue(ssh.is(Unknown.class));

        Algorithm pem = algorithm(new PemCipher(" unknown-cipher "));
        assertEquals("unknown-cipher", pem.asString());
        assertTrue(pem.is(Unknown.class));
    }

    @Test
    void unknownPbes2CipherKeepsItsOidAndTheKnownKdf() {
        var cipher = new ASN1ObjectIdentifier("1.2.392.200011.61.1.1.1.4");
        Algorithm scheme =
                algorithm(pbes2(pbkdf2(PKCSObjectIdentifiers.id_hmacWithSHA256), cipher));
        assertEquals(Set.of("PBKDF2-HMAC-SHA-256", cipher.getId()), algorithms(scheme));
        assertEquals(cipher.getId(), oid(scheme.hasChildOfType(Unknown.class).orElseThrow()));
    }

    @Test
    void unknownPbes2KdfKeepsItsOidAndTheKnownCipher() {
        var kdf =
                new KeyDerivationFunc(
                        new ASN1ObjectIdentifier("1.2.3.4"), new DEROctetString(SALT));
        Algorithm scheme = algorithm(pbes2(kdf, NISTObjectIdentifiers.id_aes256_GCM));
        assertEquals(Set.of("1.2.3.4", "AES-256-GCM"), algorithms(scheme));

        INode part = scheme.hasChildOfType(PasswordBasedKeyDerivationFunction.class).orElseThrow();
        assertEquals("1.2.3.4", oid(part));
        assertTrue(part.hasChildOfType(Unknown.class).isPresent());
    }

    @Test
    void unknownPrfDoesNotDefaultToHmacSha1() {
        var kdf = pbkdf2(new ASN1ObjectIdentifier("1.2.3.4"));
        Algorithm scheme = algorithm(pbes2(kdf, NISTObjectIdentifiers.id_aes192_CBC));
        assertEquals(Set.of("PBKDF2", "AES-192-CBC"), algorithms(scheme));
    }

    @Test
    void malformedPbes2ParametersKeepTheScheme() {
        Algorithm scheme =
                algorithm(
                        new Pkcs8Scheme(
                                new AlgorithmIdentifier(
                                        PKCSObjectIdentifiers.id_PBES2, new DEROctetString(SALT))));

        assertEquals("PBES2", scheme.asString());
    }

    private static Algorithm algorithm(Protection protection) {
        SecuredBy securedBy = ProtectionMapper.securedBy(protection, LOCATION);
        return securedBy.getAlgorithm().orElseThrow();
    }

    private static Pkcs8Scheme pbes2(KeyDerivationFunc kdf, ASN1ObjectIdentifier cipher) {
        EncryptionScheme scheme = new EncryptionScheme(cipher, new DEROctetString(new byte[16]));
        return new Pkcs8Scheme(
                new AlgorithmIdentifier(
                        PKCSObjectIdentifiers.id_PBES2, new PBES2Parameters(kdf, scheme)));
    }

    private static KeyDerivationFunc pbkdf2(ASN1ObjectIdentifier prf) {
        return new KeyDerivationFunc(
                PKCSObjectIdentifiers.id_PBKDF2,
                new PBKDF2Params(SALT, 2048, new AlgorithmIdentifier(prf)));
    }

    private static Set<String> algorithms(INode node) {
        return node.getChildren().values().stream()
                .filter(Algorithm.class::isInstance)
                .map(INode::asString)
                .collect(Collectors.toSet());
    }

    private static String oid(INode node) {
        return node.getChildren().get(Oid.class).asString();
    }
}
