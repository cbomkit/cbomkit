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
package org.pqca.scan.file.detect.pem;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.scan.file.detect.DetectorTestSupport.detect;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.Sha256Fingerprint;
import java.io.StringReader;
import java.io.StringWriter;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.BERSequence;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder;
import org.bouncycastle.util.io.pem.PemReader;
import org.junit.jupiter.api.Test;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.fixture.TrustedCertificates;
import org.pqca.scan.file.detect.FileContent;
import org.pqca.scan.file.material.OpenSslTrustSettings;

class PemParserTest {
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
        var file = FileContent.ofText("k.pem", text.toString());
        var findings = detect(new PemDetector(), file);
        assertEquals(1, findings.nodes().size());
        var key = assertInstanceOf(PrivateKey.class, findings.nodes().getFirst());
        assertEquals("RSA", key.getName());
        assertEquals(
                "AES-256-CBC",
                key.getSecuredBy().orElseThrow().getAlgorithm().orElseThrow().asString());
    }

    @Test
    void trustedCertificateBlocksKeepExplicitPurposesInFileOrder() throws Exception {
        // Use known and unregistered purpose identifiers in the same fixture.
        X509CertificateHolder root = Pkcs7Bundles.certificate("root");
        String serverAuth = "1.3.6.1.5.5.7.3.1";
        String emailProtection = "1.3.6.1.5.5.7.3.4";
        String unregistered = "1.2.3.4";

        // Exercise the optional fields and encodings of the OpenSSL trust trailer.
        Map<String, OpenSslTrustSettings> cases =
                Map.of(
                        TrustedCertificates.pem(
                                root,
                                List.of(unregistered, serverAuth),
                                List.of(emailProtection),
                                "alias"),
                        OpenSslTrustSettings.of(
                                oids(unregistered, serverAuth), oids(emailProtection)),
                        TrustedCertificates.pem(root, null, List.of(serverAuth), null),
                        OpenSslTrustSettings.of(null, oids(serverAuth)),
                        // p11-kit writes an empty trust list for a certificate that is only known.
                        TrustedCertificates.pem(root, List.of(), null, "neutral"),
                        OpenSslTrustSettings.of(List.of(), null),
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
                        OpenSslTrustSettings.of(oids(serverAuth), oids(emailProtection)),
                        // A streaming encoder can use indefinite lengths.
                        TrustedCertificates.pem(root, new BERSequence(purposes(serverAuth))),
                        OpenSslTrustSettings.of(oids(serverAuth), null),
                        // Newer p11-kit versions also reject anyExtendedKeyUsage, kept as written.
                        TrustedCertificates.pem(root, null, List.of("2.5.29.37.0"), null),
                        OpenSslTrustSettings.of(null, oids("2.5.29.37.0")));

        // Check purpose order before any sorting done for the report.
        cases.forEach((text, expected) -> {
            var decoded = trusted(text);
            assertEquals(root, decoded.holder());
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
            assertEquals(OpenSslTrustSettings.UNREADABLE, decoded.trust(), aux::toString);
        }

        // A legacy label and an ordinary block never carry settings.
        for (String label : List.of("X509 CERTIFICATE", "CERTIFICATE")) {
            var file = FileContent.ofText("c.pem", Pkcs7Bundles.pem(label, root.getEncoded()));
            var findings = detect(new PemDetector(), file);
            assertEquals(1, findings.nodes().size());
            var cert = assertInstanceOf(Certificate.class, findings.nodes().getFirst());
            assertEquals(
                    Sha256Fingerprint.of(root.getEncoded()).hex(),
                    cert.getIdentity().orElseThrow());
            assertEquals("PEM", cert.getCertificateFormat().orElseThrow());
            assertTrue(
                    cert.getProperties().stream()
                            .noneMatch(p -> p.name().startsWith("cbomkit:openssl")),
                    label);
        }
    }

    private static DERSequence purposes(String... ids) {
        return new DERSequence(oids(ids).toArray(ASN1Encodable[]::new));
    }

    private static PemParser.TrustedCertificate trusted(String text) {
        return assertDoesNotThrow(() -> {
            try (var reader = new PemReader(new StringReader(text))) {
                return PemParser.trustedCertificate(reader.readPemObject().getContent());
            }
        });
    }

    private static List<ASN1ObjectIdentifier> oids(String... ids) {
        return Arrays.stream(ids).map(ASN1ObjectIdentifier::new).toList();
    }
}
