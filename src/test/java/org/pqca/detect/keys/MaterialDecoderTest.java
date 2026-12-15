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
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.util.OpenSSHPublicKeyUtil;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.detect.keys.DecodedMaterial.DecodedCertificate;
import org.pqca.detect.keys.DecodedMaterial.EncryptedPrivateKey;
import org.pqca.detect.keys.DecodedMaterial.OpenSshCipher;
import org.pqca.detect.keys.DecodedMaterial.OpenSshPrivateKey;
import org.pqca.detect.keys.DecodedMaterial.PemCipher;
import org.pqca.detect.keys.DecodedMaterial.Pkcs8Scheme;
import org.pqca.detect.keys.EncodedObject.Encoding;

import java.io.ByteArrayOutputStream;
import java.io.StringWriter;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;

class MaterialDecoderTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("k.pem", 1);

    @Test
    void pkcs8EnvelopesKeepTheirEncryptionScheme() throws Exception {
        byte[] der = resource("encrypted-key.der");
        for (EncodedObject object :
                List.of(
                        new EncodedObject(Encoding.DER, "", der, LOCATION, 0),
                        pem("ENCRYPTED PRIVATE KEY", der))) {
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
    void openSshContainersNameTheirCipherAndKdfInClear() throws Exception {
        OpenSshPrivateKey encrypted =
                (OpenSshPrivateKey) single(openSsh("aes256-ctr", "bcrypt"));
        assertEquals(new OpenSshCipher("aes256-ctr", "bcrypt"), encrypted.protection());
        assertNotNull(encrypted.publicKey());

        OpenSshPrivateKey plain = (OpenSshPrivateKey) single(openSsh("none", "none"));
        assertNull(plain.protection());
        assertNotNull(plain.publicKey());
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

    private static EncodedObject pem(String label, byte[] der) {
        String text =
                "-----BEGIN " + label + "-----\n"
                        + Base64.getMimeEncoder().encodeToString(der)
                        + "\n-----END " + label + "-----\n";
        return new EncodedObject(
                Encoding.PEM, label, text.getBytes(StandardCharsets.US_ASCII), LOCATION, 0);
    }

    /** A container header up to the first public key; the decoder reads no further. */
    private static EncodedObject openSsh(String cipher, String kdf) throws Exception {
        byte[] publicKey =
                OpenSSHPublicKeyUtil.encodePublicKey(
                        new Ed25519PrivateKeyParameters(new SecureRandom()).generatePublicKey());
        ByteArrayOutputStream container = new ByteArrayOutputStream();
        container.write("openssh-key-v1\0".getBytes(StandardCharsets.US_ASCII));
        container.write(sshString(cipher.getBytes(StandardCharsets.US_ASCII)));
        container.write(sshString(kdf.getBytes(StandardCharsets.US_ASCII)));
        container.write(sshString(new byte[0]));
        container.write(ByteBuffer.allocate(4).putInt(1).array());
        container.write(sshString(publicKey));
        return pem("OPENSSH PRIVATE KEY", container.toByteArray());
    }

    private static byte[] sshString(byte[] value) {
        return ByteBuffer.allocate(4 + value.length).putInt(value.length).put(value).array();
    }

    private static byte[] resource(String name) throws Exception {
        try (var input = MaterialDecoderTest.class.getResourceAsStream("/fixtures/" + name)) {
            assertNotNull(input, "Missing test fixture: " + name);
            return input.readAllBytes();
        }
    }
}
