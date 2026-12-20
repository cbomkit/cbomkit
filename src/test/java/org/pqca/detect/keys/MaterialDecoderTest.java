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
package org.pqca.detect.keys;

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.utils.DetectionLocation;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder;
import org.junit.jupiter.api.Test;
import org.pqca.detect.keys.DecodedMaterial.DecodedCertificate;
import org.pqca.detect.keys.DecodedMaterial.EncryptedPrivateKey;
import org.pqca.detect.keys.DecodedMaterial.OpenSshCipher;
import org.pqca.detect.keys.DecodedMaterial.OpenSshPrivateKey;
import org.pqca.detect.keys.DecodedMaterial.PemCipher;
import org.pqca.detect.keys.DecodedMaterial.Pkcs8Scheme;
import org.pqca.detect.keys.EncodedObject.Encoding;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.fixture.Pkcs7Bundles;

import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

class MaterialDecoderTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("k.pem", 1);

    @Test
    void pkcs8EnvelopesKeepTheirEncryptionScheme() throws Exception {
        byte[] der;
        try (var input = getClass().getResourceAsStream("/fixtures/encrypted-key.der")) {
            assertNotNull(input, "Missing test fixture: encrypted-key.der");
            der = input.readAllBytes();
        }
        for (EncodedObject object :
                List.of(
                        new EncodedObject(Encoding.DER, "", der, LOCATION, 0),
                        encryptedKeyPem(der))) {
            EncryptedPrivateKey key = (EncryptedPrivateKey) single(object);
            Pkcs8Scheme scheme = assertInstanceOf(Pkcs8Scheme.class, key.protection());
            assertEquals(PKCSObjectIdentifiers.id_PBES2, scheme.scheme().getAlgorithm());
        }
    }

    @Test
    void legacyPemKeysKeepTheirDekInfoCipher() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        StringWriter text = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(text)) {
            writer.writeObject(
                    generator.generateKeyPair().getPrivate(),
                    new JcePEMEncryptorBuilder("AES-256-CBC")
                            .setProvider(new BouncyCastleProvider())
                            .build("secret".toCharArray()));
        }
        EncodedObject object =
                new EncodedObject(
                        Encoding.PEM,
                        "RSA PRIVATE KEY",
                        text.toString().getBytes(StandardCharsets.US_ASCII),
                        LOCATION,
                        0);
        EncryptedPrivateKey key = (EncryptedPrivateKey) single(object);
        assertEquals("RSA", key.keyType());
        assertEquals(new PemCipher("AES-256-CBC"), key.protection());
    }

    @Test
    void openSshBcryptRoundsAreUnsignedAndSpecificToBcrypt() throws Exception {
        byte[] options = OpenSshKeys.bcryptOptions(0x80000001);
        OpenSshPrivateKey encrypted = openSsh("aes256-ctr", "bcrypt", options);
        assertEquals(new OpenSshCipher("aes256-ctr", "bcrypt", 2147483649L), encrypted.protection());
        assertNotNull(encrypted.publicKey());

        OpenSshPrivateKey other = openSsh("aes256-ctr", "other", options);
        assertEquals(new OpenSshCipher("aes256-ctr", "other", null), other.protection());

        OpenSshPrivateKey plain = openSsh("none", "none", new byte[0]);
        assertNull(plain.protection());
        assertNotNull(plain.publicKey());
    }

    @Test
    void unreadableBcryptOptionsKeepTheKeyWithoutGuessingRounds() throws Exception {
        byte[] options = OpenSshKeys.bcryptOptions(16);
        for (byte[] malformed : List.of(new byte[0], Arrays.copyOf(options, options.length - 1))) {
            OpenSshPrivateKey key = openSsh("aes256-ctr", "bcrypt", malformed);
            assertEquals(new OpenSshCipher("aes256-ctr", "bcrypt", null), key.protection());
            assertNotNull(key.publicKey());
        }
    }

    @Test
    void pkcs7BundlesYieldEveryCertificateInTheirSet() throws Exception {
        List<X509CertificateHolder> chain =
                List.of(
                        Pkcs7Bundles.certificate("one"),
                        Pkcs7Bundles.certificate("two"),
                        Pkcs7Bundles.certificate("three"));
        List<Certificate> asn1 = chain.stream().map(X509CertificateHolder::toASN1Structure).toList();
        byte[] der = Pkcs7Bundles.der(asn1);
        Map<String, EncodedObject> forms =
                Map.of(
                        "DER", new EncodedObject(Encoding.DER, "", der, LOCATION, 0),
                        "BER",
                                new EncodedObject(
                                        Encoding.DER, "", Pkcs7Bundles.ber(asn1), LOCATION, 0),
                        "PKCS7", pemObject("PKCS7", Pkcs7Bundles.pem("PKCS7", der)),
                        "CMS", pemObject("CMS", Pkcs7Bundles.pem("CMS", der)),
                        // Some tools label a bundle CERTIFICATE.
                        "CERTIFICATE",
                                pemObject("CERTIFICATE", Pkcs7Bundles.pem("CERTIFICATE", der)));
        forms.forEach(
                (form, object) -> {
                    List<DecodedMaterial> decoded = decode(object);
                    assertEquals(
                            List.of("CN=one", "CN=three", "CN=two"),
                            subjects(decoded),
                            form);
                    String format = form.equals("DER") || form.equals("BER") ? "DER" : "PEM";
                    decoded.forEach(
                            m -> assertEquals(format, ((DecodedCertificate) m).format(), form));
                });
    }

    @Test
    void anUnreadableEntryDoesNotHideTheRestOfTheSet() throws Exception {
        Certificate first = Pkcs7Bundles.certificate("first").toASN1Structure();
        Certificate last = Pkcs7Bundles.certificate("last").toASN1Structure();
        // An entry that is a sequence but not a certificate, as an attribute certificate would be.
        DERSequence notACertificate = new DERSequence(new ASN1Integer(7));
        byte[] der = Pkcs7Bundles.der(List.of(first, notACertificate, last));
        List<DecodedMaterial> decoded =
                decode(new EncodedObject(Encoding.DER, "", der, LOCATION, 0));
        assertEquals(List.of("CN=first", "CN=last"), subjects(decoded));
    }

    @Test
    void signedDataWithoutCertificatesYieldsNothing() throws Exception {
        byte[] der = Pkcs7Bundles.der(List.of());
        assertEquals(List.of(), decode(new EncodedObject(Encoding.DER, "", der, LOCATION, 0)));
        // Other CMS content types, such as enveloped data, hold no certificate set.
        byte[] enveloped =
                new ContentInfo(CMSObjectIdentifiers.envelopedData, new DERSequence())
                        .getEncoded(ASN1Encoding.DER);
        assertEquals(
                List.of(), decode(new EncodedObject(Encoding.DER, "", enveloped, LOCATION, 0)));
    }

    /** The subjects of decoded certificates, sorted, because DER orders a SET OF by encoding. */
    private static List<String> subjects(List<DecodedMaterial> decoded) {
        return decoded.stream()
                .map(m -> ((DecodedCertificate) m).holder().getSubject().toString())
                .sorted()
                .toList();
    }

    private static List<DecodedMaterial> decode(EncodedObject object) {
        try {
            return MaterialDecoder.decode(object);
        } catch (Exception error) {
            throw new AssertionError(error);
        }
    }

    private static EncodedObject pemObject(String label, String text) {
        return new EncodedObject(
                Encoding.PEM, label, text.getBytes(StandardCharsets.US_ASCII), LOCATION, 0);
    }

    private static DecodedMaterial single(EncodedObject object) throws Exception {
        List<DecodedMaterial> decoded = MaterialDecoder.decode(object);
        assertEquals(1, decoded.size(), decoded::toString);
        return decoded.getFirst();
    }

    private static EncodedObject encryptedKeyPem(byte[] der) {
        String label = "ENCRYPTED PRIVATE KEY";
        String text =
                "-----BEGIN " + label + "-----\n"
                        + Base64.getMimeEncoder().encodeToString(der)
                        + "\n-----END " + label + "-----\n";
        return pemObject(label, text);
    }

    private static OpenSshPrivateKey openSsh(String cipher, String kdf, byte[] options) throws Exception {
        String pem = OpenSshKeys.pem(cipher, kdf, options);
        return (OpenSshPrivateKey) single(pemObject("OPENSSH PRIVATE KEY", pem));
    }
}
