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

import com.ibm.mapper.utils.DetectionLocation;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.BERSequence;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.cms.CMSObjectIdentifiers;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.fixture.TrustedCertificates;
import org.pqca.scan.file.detect.material.DecodedMaterial.DecodedCertificate;
import org.pqca.scan.file.detect.material.DecodedMaterial.EncryptedPrivateKey;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenSshCipher;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenSshPrivateKey;
import org.pqca.scan.file.detect.material.DecodedMaterial.OpenSslTrust;
import org.pqca.scan.file.detect.material.DecodedMaterial.PemCipher;
import org.pqca.scan.file.detect.material.DecodedMaterial.Pkcs8Scheme;
import org.pqca.scan.file.detect.material.EncodedObject.Encoding;

class MaterialDecoderTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("k.pem", 1);

    @Test
    void pkcs8EnvelopesKeepTheirEncryptionScheme() throws Exception {
        // Read the encrypted envelope once for both representations.
        byte[] der;
        try (var input = getClass().getResourceAsStream("/fixtures/encrypted-key.der")) {
            assertNotNull(input, "Missing test fixture: encrypted-key.der");
            der = input.readAllBytes();
        }

        // Check that the PEM wrapper leaves the inner scheme intact.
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
        // Use a traditional encrypted PEM to put the cipher in the DEK-Info header.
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

        // Decode the block without supplying the encryption password.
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
        // Set the high bit so a signed round count would produce a different value.
        byte[] options = OpenSshKeys.bcryptOptions(0x80000001);
        OpenSshPrivateKey encrypted = openSsh("aes256-ctr", "bcrypt", options);
        assertEquals(
                new OpenSshCipher("aes256-ctr", "bcrypt", 2147483649L), encrypted.protection());
        assertNotNull(encrypted.publicKey());

        // The same bytes have no bcrypt meaning under a different KDF.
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
        // Build a single certificate set to compare across container encodings.
        List<X509CertificateHolder> chain =
                List.of(
                        Pkcs7Bundles.certificate("one"),
                        Pkcs7Bundles.certificate("two"),
                        Pkcs7Bundles.certificate("three"));
        List<Certificate> asn1 =
                chain.stream().map(X509CertificateHolder::toASN1Structure).toList();
        byte[] der = Pkcs7Bundles.der(asn1);

        // Wrap the set using the binary and armored forms accepted by the decoder.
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

        // Check the full set independently of its encoded order.
        forms.forEach((form, object) -> {
            List<DecodedMaterial> decoded = decode(object);
            assertEquals(List.of("CN=one", "CN=three", "CN=two"), subjects(decoded), form);
            String format = form.equals("DER") || form.equals("BER") ? "DER" : "PEM";
            decoded.forEach(m -> assertEquals(format, ((DecodedCertificate) m).format(), form));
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
    void trustedCertificateBlocksKeepExplicitPurposesInFileOrder() throws Exception {
        // Use known and unregistered purpose identifiers in the same fixture.
        X509CertificateHolder root = Pkcs7Bundles.certificate("root");
        String serverAuth = "1.3.6.1.5.5.7.3.1";
        String emailProtection = "1.3.6.1.5.5.7.3.4";
        String unregistered = "1.2.3.4";

        // Exercise the optional fields and encodings of the OpenSSL trust trailer.
        Map<String, OpenSslTrust> cases =
                Map.of(
                        TrustedCertificates.pem(
                                root,
                                List.of(unregistered, serverAuth),
                                List.of(emailProtection),
                                "alias"),
                        OpenSslTrust.of(oids(unregistered, serverAuth), oids(emailProtection)),
                        TrustedCertificates.pem(root, null, List.of(serverAuth), null),
                        OpenSslTrust.of(null, oids(serverAuth)),
                        // p11-kit writes an empty trust list for a certificate that is only known.
                        TrustedCertificates.pem(root, List.of(), null, "neutral"),
                        OpenSslTrust.of(List.of(), null),
                        // Every field, in the order X509_CERT_AUX defines them.
                        TrustedCertificates.pem(
                                root,
                                new DERSequence(
                                        new ASN1Encodable[] {
                                            purposes(serverAuth),
                                            new DERTaggedObject(
                                                    false, 0, purposes(emailProtection)),
                                            new DERUTF8String("alias"),
                                            new DEROctetString(new byte[] {1}),
                                            new DERTaggedObject(false, 1, new DERSequence())
                                        })),
                        OpenSslTrust.of(oids(serverAuth), oids(emailProtection)),
                        // A streaming encoder can use indefinite lengths.
                        TrustedCertificates.pem(root, new BERSequence(purposes(serverAuth))),
                        OpenSslTrust.of(oids(serverAuth), null),
                        // Newer p11-kit versions also reject anyExtendedKeyUsage, kept as written.
                        TrustedCertificates.pem(root, null, List.of("2.5.29.37.0"), null),
                        OpenSslTrust.of(null, oids("2.5.29.37.0")));

        // Check purpose order before any sorting done for the report.
        cases.forEach((text, expected) -> {
            var decoded = trusted(text);
            assertEquals(root, decoded.holder());
            assertEquals("PEM", decoded.format());
            assertEquals(expected, decoded.trust());
        });
    }

    @Test
    void trustedCertificateBlocksWithoutSettingsOrWithUnreadableSettingsKeepTheCertificate()
            throws Exception {
        X509CertificateHolder root = Pkcs7Bundles.certificate("root");

        // openssl x509 -trustout without trust options or after -clrtrust, a p11-kit anchor with
        // only an alias, and blocks with only a key identifier or other algorithms.
        List<String> withoutLists =
                List.of(
                        Pkcs7Bundles.pem("TRUSTED CERTIFICATE", root.getEncoded()),
                        TrustedCertificates.pem(root, new DERSequence()),
                        TrustedCertificates.pem(root, null, null, "anchor"),
                        TrustedCertificates.pem(
                                root, new DERSequence(new DEROctetString(new byte[] {1}))),
                        TrustedCertificates.pem(
                                root,
                                new DERSequence(new DERTaggedObject(false, 1, new DERSequence()))));

        for (String text : withoutLists) {
            var decoded = trusted(text);
            assertEquals(root, decoded.holder());
            assertNull(decoded.trust());
        }

        // OpenSSL refuses to load each of these, so none can be reported as partial settings.
        var trust = purposes("1.3.6.1.5.5.7.3.1");
        var reject = new DERTaggedObject(false, 0, purposes("1.3.6.1.5.5.7.3.4"));
        List<ASN1Encodable> malformed =
                List.of(
                        new DERSequence(new DERSequence(new ASN1Integer(10))),
                        new ASN1Integer(-1),
                        new DERSequence(new ASN1Encodable[] {new DERUTF8String("alias"), trust}),
                        new DERSequence(new ASN1Encodable[] {reject, trust}),
                        new DERSequence(new ASN1Encodable[] {trust, trust}),
                        new DERSequence(new ASN1Encodable[] {trust, new ASN1Integer(1)}));

        for (var aux : malformed) {
            var decoded = trusted(TrustedCertificates.pem(root, aux));
            assertEquals(root, decoded.holder());
            assertEquals(OpenSslTrust.UNREADABLE, decoded.trust(), aux::toString);
        }

        // A legacy label and an ordinary block never carry settings.
        for (String label : List.of("X509 CERTIFICATE", "CERTIFICATE")) {
            var object = pemObject(label, Pkcs7Bundles.pem(label, root.getEncoded()));
            assertNull(((DecodedCertificate) single(object)).trust(), label);
        }
    }

    private static DERSequence purposes(String... ids) {
        return new DERSequence(oids(ids).toArray(ASN1Encodable[]::new));
    }

    private static DecodedCertificate trusted(String text) {
        try {
            return (DecodedCertificate) single(pemObject("TRUSTED CERTIFICATE", text));
        } catch (Exception error) {
            throw new AssertionError(error);
        }
    }

    private static List<ASN1ObjectIdentifier> oids(String... ids) {
        return Arrays.stream(ids).map(ASN1ObjectIdentifier::new).toList();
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
                "-----BEGIN "
                        + label
                        + "-----\n"
                        + Base64.getMimeEncoder().encodeToString(der)
                        + "\n-----END "
                        + label
                        + "-----\n";
        return pemObject(label, text);
    }

    private static OpenSshPrivateKey openSsh(String cipher, String kdf, byte[] options)
            throws Exception {
        String pem = OpenSshKeys.pem(cipher, kdf, options);
        return (OpenSshPrivateKey) single(pemObject("OPENSSH PRIVATE KEY", pem));
    }
}
