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
package org.pqca;

import static org.junit.jupiter.api.Assertions.*;
import static org.pqca.ScanReports.*;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.annotation.Nonnull;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.crypto.spec.DHParameterSpec;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.PublicSubkeyPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.crypto.agreement.DHStandardGroups;
import org.bouncycastle.jcajce.spec.DHDomainParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.api.OpenPGPKeyGenerator;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPImplementation;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPKeyGenerator;
import org.bouncycastle.openpgp.operator.PBESecretKeyEncryptorFactory;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;
import org.bouncycastle.openpgp.operator.bc.BcCFBSecretKeyEncryptorFactory;
import org.bouncycastle.openssl.PKCS8Generator;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder;
import org.bouncycastle.util.io.pem.PemWriter;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.pqca.fixture.OpenSshKeys;
import org.pqca.scan.code.CodeScanner;
import org.pqca.scanning.Language;
import org.pqca.scanning.LanguageAdapter;

class KeyAlgorithmsTest {
    private static final boolean JAVA_BUNDLED =
            LanguageAdapter.bundled().containsKey(Language.JAVA);
    @Nonnull @TempDir Path temp;

    @Test
    void armoredOpenPgpBlocksReportBothRsaKeysWithoutCredentials() throws Exception {
        // Write both halves of the ring and record where the public armor begins.
        Path root = Files.createDirectory(temp.resolve("keys"));
        var ring =
                new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_4)
                        .withPrimaryKey(g -> g.generateRsaKeyPair(2048))
                        .addEncryptionSubkey(g -> g.generateRsaKeyPair(2048))
                        .build();
        String secret = ring.toAsciiArmoredString();
        long publicLine = secret.lines().count() + 1;
        Files.writeString(
                root.resolve("export.asc"), secret + ring.toCertificate().toAsciiArmoredString());

        // Check that both schema versions retain the same keys and source lines.
        for (Version version : List.of(Version.VERSION_16, Version.VERSION_17)) {
            JsonNode report = directory(root, version);
            var components = byReference(report);
            JsonNode rsa = algorithm(components, "RSA-2048", "pke");
            var publicValues = new HashSet<String>();

            // Two private keys, two public keys and one algorithm, no credential.
            assertEquals(5, components.size());
            for (JsonNode key : components.values()) {
                if (key.equals(rsa)) {
                    continue;
                }
                JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
                assertEquals(2048, material.path("size").asInt());
                assertEquals(rsa.get("bom-ref"), material.get("algorithmRef"));
                assertEquals(List.of(rsa.get("bom-ref").asText()), dependsOn(report, key));
                assertFalse(material.has("securedBy"));
                assertEquals("export.asc", location(key));
                int line = key.at("/evidence/occurrences/0/line").asInt();
                if ("private-key".equals(material.path("type").asText())) {
                    assertEquals(1, line);
                    assertEquals("OpenPGP", material.path("format").asText());
                    assertFalse(material.has("value"));
                } else {
                    assertEquals("public-key", material.path("type").asText());
                    assertEquals(publicLine, line);
                    assertEquals("DER", material.path("format").asText());
                    String value = material.path("value").asText();
                    var info = SubjectPublicKeyInfo.getInstance(Base64.getDecoder().decode(value));
                    assertEquals(
                            PKCSObjectIdentifiers.rsaEncryption,
                            info.getAlgorithm().getAlgorithm());
                    assertTrue(publicValues.add(value));
                }
            }

            assertEquals(2, publicValues.size());
        }
    }

    @Test
    void openPgpPrimaryAndSubkeyShareACipherButKeepTheirOwnS2kCosts() throws Exception {
        // Use one ring with different derivation costs for the primary key and subkey.
        Path root = Files.createDirectory(temp.resolve("keys"));
        Files.write(root.resolve("ring"), openPgpRingWithDifferentCosts());

        // Distinguish the signing and agreement keys by their algorithm references.
        JsonNode report = directory(root);
        var components = byReference(report);
        JsonNode ed = algorithm(components, "Ed25519", "signature");
        JsonNode x = algorithm(components, "x25519", "key-agree");
        assertEquals("Edwards25519", ed.at("/cryptoProperties/algorithmProperties/curve").asText());
        assertEquals("Curve25519", x.at("/cryptoProperties/algorithmProperties/curve").asText());

        // Associate each algorithm with its own expanded S2K byte count.
        var counts =
                Map.of(
                        ed.get("bom-ref").asText(), "65536-octets",
                        x.get("bom-ref").asText(), "131072-octets");
        JsonNode aes = algorithm(components, "AES-128-CFB", "block-cipher");
        String digest = algorithm(components, "SHA-256", "hash").get("bom-ref").asText();

        // Follow each key's protection links to the shared cipher and its own KDF.
        Set<String> algorithms = new HashSet<>();
        for (JsonNode key : components.values()) {
            JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
            if (!material.isObject()) {
                continue;
            }
            assertEquals("private-key", material.path("type").asText());
            assertEquals(256, material.path("size").asInt());
            assertFalse(material.has("value"));
            assertEquals("ring", location(key));
            assertFalse(key.at("/evidence/occurrences/0").has("line"));

            String ref = material.path("algorithmRef").asText();
            assertTrue(algorithms.add(ref));
            String count = counts.get(ref);
            assertNotNull(count, ref);
            JsonNode kdf =
                    algorithm(components, "OpenPGP-S2K-Iterated-Salted-SHA-256-" + count, "kdf");
            assertOpenPgpProtection(report, key, aes, kdf, count);
            assertEquals(List.of(digest), dependsOn(report, kdf));
        }

        assertEquals(counts.keySet(), algorithms);
    }

    private static byte[] openPgpRingWithDifferentCosts() throws Exception {
        var bc = new BcOpenPGPImplementation();

        // The encoded counts 0x60 and 0x70 expand to 65,536 and 131,072 octets respectively.
        PBESecretKeyEncryptorFactory protect =
                (passphrase, key) ->
                        new BcCFBSecretKeyEncryptorFactory(
                                        SymmetricKeyAlgorithmTags.AES_128,
                                        key instanceof PublicSubkeyPacket ? 0x70 : 0x60)
                                .build(passphrase, key);

        return new OpenPGPKeyGenerator(
                        bc,
                        PublicKeyPacket.VERSION_6,
                        bc.pgpKeyPairGeneratorProvider(),
                        bc.pgpDigestCalculatorProvider(),
                        protect,
                        bc.keyFingerPrintCalculator(),
                        new Date())
                .withPrimaryKey(PGPKeyPairGenerator::generateEd25519KeyPair)
                .addEncryptionSubkey(PGPKeyPairGenerator::generateX25519KeyPair)
                .build("test".toCharArray())
                .getEncoded();
    }

    @Test
    void openPgpAeadKeyReportsArgon2idWithMemoryPassesAndLanes() throws Exception {
        // Protect an armored key with an AEAD cipher and Argon2.
        Path root = Files.createDirectory(temp.resolve("keys"));
        var ring =
                new BcOpenPGPKeyGenerator(PublicKeyPacket.VERSION_6)
                        .withPrimaryKey(PGPKeyPairGenerator::generateEd25519KeyPair)
                        .build("test".toCharArray());
        Files.writeString(root.resolve("protected.asc"), ring.toAsciiArmoredString());

        // Check the key, cipher and derivation parameters through the report's references.
        JsonNode report = directory(root);
        var components = byReference(report);
        JsonNode key = privateKey(components, "protected.asc");
        JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        JsonNode ed = algorithm(components, "Ed25519", "signature");
        JsonNode aes = algorithm(components, "AES-256-OCB", "block-cipher");
        JsonNode kdf = algorithm(components, "Argon2id-65536-3-4", "kdf");

        assertEquals(ed.get("bom-ref"), material.get("algorithmRef"));
        assertOpenPgpProtection(report, key, aes, kdf, "id");
    }

    private static void assertOpenPgpProtection(
            JsonNode report, JsonNode key, JsonNode cipher, JsonNode kdf, String parameterSet) {
        JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertEquals(cipher.get("bom-ref"), material.at("/securedBy/algorithmRef"));
        assertEquals(
                parameterSet,
                kdf.at("/cryptoProperties/algorithmProperties/parameterSetIdentifier").asText());
        assertEquals(
                Set.of(
                        material.get("algorithmRef").asText(),
                        cipher.get("bom-ref").asText(),
                        kdf.get("bom-ref").asText()),
                Set.copyOf(dependsOn(report, key)));
        assertTrue(dependsOn(report, cipher).isEmpty());
    }

    @Test
    void escapedPemLiteralsReportKeysAtTheirSourceLinesWithoutCredentials() throws Exception {
        // Embed a PEM key with escaped CRLFs in a single source line.
        Path root = Files.createDirectory(temp.resolve("checkout"));
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(1024);
        StringWriter pem = new StringWriter();
        try (var writer = new JcaPEMWriter(pem)) {
            writer.writeObject(rsa.generateKeyPair().getPrivate());
        }
        String literal = String.join("\\r\\n", pem.toString().lines().toList());
        Files.writeString(root.resolve("rsa.js"), "// config\n\nconst key = '" + literal + "';\n");

        // Use a different key size to distinguish the embedded OpenSSH key.
        rsa.initialize(3072);
        String ssh = OpenSshKeys.pem(rsa.generateKeyPair().getPublic()).replace("\r\n", "\n");
        Files.writeString(
                root.resolve("rsa.json"),
                "{\n  \"type\": \"rsa\",\n  \"private_key\": "
                        + JSON.writeValueAsString(ssh)
                        + "\n}\n");
        Files.writeString(
                root.resolve("header.cs"),
                "const string Header = \"-----BEGIN PRIVATE KEY-----\";");

        // Check the original source locations and algorithms after unescaping.
        var components = byReference(directory(root));
        assertEmbeddedRsaKey(components, "rsa.js", "PEM", 1024);
        assertEmbeddedRsaKey(components, "rsa.json", "OpenSSH", 3072);

        // Only the two keys and their algorithms, with no credential or header-only finding.
        assertEquals(4, components.size());
    }

    private static void assertEmbeddedRsaKey(
            Map<String, JsonNode> components, String file, String format, int bits) {
        JsonNode key = privateKey(components, file);
        assertEquals(3, key.at("/evidence/occurrences/0/line").asInt(), file);

        JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertEquals(format, material.path("format").asText(), file);
        assertEquals(bits, material.path("size").asInt(), file);

        JsonNode rsa = algorithm(components, "RSA-" + bits, "pke");
        assertEquals(rsa.get("bom-ref"), material.get("algorithmRef"), file);
        assertFalse(material.has("value"));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void namedEcKeysAndJavaReportTheSameCurves(Version version) throws Exception {
        // Select curves supported by the file and source analyzers.
        Path root = Files.createDirectory(temp.resolve("checkout"));
        List<String> curves =
                List.of(
                        "secp192r1",
                        "secp224r1",
                        "secp256k1",
                        "secp256r1",
                        "secp384r1",
                        "secp521r1",
                        "Brainpoolp256r1",
                        "Brainpoolp384r1",
                        "Brainpoolp512r1",
                        "sect163k1",
                        "sect163r2",
                        "sect233k1",
                        "sect233r1",
                        "sect283k1",
                        "sect283r1",
                        "sect409k1",
                        "sect409r1",
                        "sect571k1",
                        "sect571r1");

        // Generate a key pair and matching source example for each curve.
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", new BouncyCastleProvider());
        for (String curve : curves) {
            generator.initialize(new ECGenParameterSpec(curve));
            writePair(root, curve, generator);
            Files.writeString(
                    root.resolve("Use" + curve + ".java"),
                    """
                    import java.security.KeyPairGenerator;
                    import java.security.spec.ECGenParameterSpec;
                    class Use%s {
                        void generate() throws Exception {
                            var generator = KeyPairGenerator.getInstance("EC", "BC");
                            generator.initialize(new ECGenParameterSpec("%s"));
                            generator.generateKeyPair();
                        }
                    }
                    """
                            .formatted(curve, curve));
        }

        // Bouncy Castle knows SM2, but the shared mapper has no curve node for it.
        generator.initialize(new ECGenParameterSpec("sm2p256v1"));
        writePair(root, "sm2p256v1", generator);

        // Compare the file results with the Java analyzer when it is bundled.
        var files = byReference(directory(root, version));
        Map<String, JsonNode> code =
                JAVA_BUNDLED ? byReference(scan(new CodeScanner(), root, version)) : Map.of();
        for (String curve : curves) {
            JsonNode ec = pairAlgorithm(files, curve, X9ObjectIdentifiers.id_ecPublicKey);
            assertEquals("EC-" + curve, ec.path("name").asText());
            JsonNode keyProperties = ec.at("/cryptoProperties/algorithmProperties");
            assertEquals(curve, keyProperties.path("curve").asText());
            if (version == Version.VERSION_17) {
                assertTrue(keyProperties.hasNonNull("ellipticCurve"), curve);
            }
            if (JAVA_BUNDLED) {
                JsonNode java = algorithm(code, ec.get("name").asText(), "pke");
                assertEquals("Use" + curve + ".java", location(java));
                JsonNode javaProperties = java.at("/cryptoProperties/algorithmProperties");
                assertEquals(curve, javaProperties.path("curve").asText());
                assertEquals(
                        keyProperties.get("ellipticCurve"),
                        javaProperties.get("ellipticCurve"),
                        curve);
            }
        }

        // An unmapped curve should still identify the key as EC.
        JsonNode sm2 = pairAlgorithm(files, "sm2p256v1", X9ObjectIdentifiers.id_ecPublicKey);
        assertEquals("EC", sm2.path("name").asText());
        JsonNode properties = sm2.at("/cryptoProperties/algorithmProperties");
        assertFalse(properties.has("curve"));
        assertFalse(properties.has("ellipticCurve"));
    }

    @Test
    void bothDhEncodingsReportKeyAgreementWithTheirOwnOid() throws Exception {
        var group = DHStandardGroups.rfc7919_ffdhe2048;

        // Including the subgroup order q selects X9.42 instead of PKCS#3.
        assertDhPair(
                PKCSObjectIdentifiers.dhKeyAgreement,
                new DHParameterSpec(group.getP(), group.getG()));
        assertDhPair(X9ObjectIdentifiers.dhpublicnumber, new DHDomainParameterSpec(group));
    }

    private void assertDhPair(ASN1ObjectIdentifier oid, DHParameterSpec parameters)
            throws Exception {
        // Scan separately: the collector merges algorithms named FFDH and omits conflicting OIDs.
        Path root = Files.createDirectory(temp.resolve(oid.getId()));
        KeyPairGenerator generator = KeyPairGenerator.getInstance("DH", new BouncyCastleProvider());
        generator.initialize(parameters);
        writePair(root, "dh", generator);

        // Both halves must reference the algorithm carrying this encoding's OID.
        var files = byReference(directory(root));
        JsonNode dh = pairAlgorithm(files, "dh", oid);
        assertEquals("FFDH", dh.path("name").asText());
        assertEquals(
                "key-agree", dh.at("/cryptoProperties/algorithmProperties/primitive").asText());
    }

    private static JsonNode pairAlgorithm(
            Map<String, JsonNode> components, String name, ASN1ObjectIdentifier oid) {
        // Follow the private key's reference to the shared algorithm.
        JsonNode key = privateKey(components, name + ".key");
        String ref =
                key.at("/cryptoProperties/relatedCryptoMaterialProperties/algorithmRef").asText();
        JsonNode algorithm = components.get(ref);

        assertNotNull(algorithm, name);
        assertEquals(oid.getId(), algorithm.at("/cryptoProperties/oid").asText(), name);
        assertEquals(
                Set.of(name + ".key", name + ".pub"),
                Set.copyOf(algorithm.at("/evidence/occurrences").findValuesAsText("location")));

        return algorithm;
    }

    @Test
    void javaAndLegacyPemNameTheSameTripleDesCipher() throws Exception {
        // Create a legacy PEM whose protection identifies a three-key cipher.
        Path root = Files.createDirectory(temp.resolve("checkout"));
        var key = KeyPairGenerator.getInstance("RSA").generateKeyPair().getPrivate();
        try (var writer = new JcaPEMWriter(Files.newBufferedWriter(root.resolve("legacy.pem")))) {
            writer.writeObject(
                    key,
                    new JcePEMEncryptorBuilder("DES-EDE3-CBC")
                            .setProvider(new BouncyCastleProvider())
                            .build("test".toCharArray()));
        }

        // Include two key sizes and a transformation with no size information.
        writeTripleDesUse(root, "Legacy", 24);
        writeTripleDesUse(root, "Backup", 24);
        writeTripleDesUse(root, "TwoKey", 16);
        Files.writeString(
                root.resolve("Unsized.java"),
                """
                import javax.crypto.Cipher;
                class Unsized {
                    Cipher cipher() throws Exception {
                        return Cipher.getInstance("DESede/CBC/PKCS5Padding");
                    }
                }
                """);

        // Verify the PEM protection link before comparing with the source analyzer.
        var files = byReference(directory(root));
        JsonNode pem = algorithm(files, "3DES-168-CBC", "block-cipher");
        assertEquals("legacy.pem", location(pem));
        JsonNode material =
                privateKey(files, "legacy.pem")
                        .at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertEquals(pem.get("bom-ref"), material.at("/securedBy/algorithmRef"));

        if (!JAVA_BUNDLED) {
            return;
        }

        var code = byReference(scan(new CodeScanner(), root, Version.VERSION_17));
        JsonNode java = algorithm(code, pem.get("name").asText(), "block-cipher");
        assertEquals(
                Set.of("Legacy.java", "Backup.java"),
                Set.copyOf(java.at("/evidence/occurrences").findValuesAsText("location")));
        assertEquals(
                "168",
                java.at("/cryptoProperties/algorithmProperties/parameterSetIdentifier").asText());

        // The shorter key material should produce a distinct algorithm.
        JsonNode twoKey = algorithm(code, "3DES-112-CBC", "block-cipher");
        assertEquals("TwoKey.java", location(twoKey));
        assertEquals(
                "112",
                twoKey.at("/cryptoProperties/algorithmProperties/parameterSetIdentifier").asText());

        // The key factory reports a nested copy of the key spec as well as the direct finding.
        for (JsonNode component : code.values()) {
            JsonNode keyProperties =
                    component.at("/cryptoProperties/relatedCryptoMaterialProperties");
            if (keyProperties.has("size")) {
                String file = location(component);
                int bits = file.equals("TwoKey.java") ? 112 : 168;
                assertEquals(bits, keyProperties.path("size").asInt(), file);
            }
        }

        // The transformation alone does not specify a key length.
        JsonNode unsized = algorithm(code, "3DES-CBC", "block-cipher");
        assertEquals("Unsized.java", location(unsized));
        assertFalse(
                unsized.at("/cryptoProperties/algorithmProperties").has("parameterSetIdentifier"));
    }

    private static void writeTripleDesUse(Path root, String name, int bytes) throws Exception {
        // Bouncy Castle accepts both the 16-byte and 24-byte encodings.
        Files.writeString(
                root.resolve(name + ".java"),
                """
                import java.io.DataInputStream;
                import javax.crypto.Cipher;
                import javax.crypto.SecretKeyFactory;
                import javax.crypto.spec.SecretKeySpec;
                class %s {
                    Cipher encrypt(DataInputStream input) throws Exception {
                        byte[] encoded = new byte[%d];
                        input.readFully(encoded);
                        SecretKeySpec key = new SecretKeySpec(encoded, "DESede");
                        SecretKeyFactory.getInstance("DESede", "BC").translateKey(key);
                        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding", "BC");
                        cipher.init(Cipher.ENCRYPT_MODE, key);
                        return cipher;
                    }
                }
                """
                        .formatted(name, bytes));
    }

    @Test
    void eachKeyReferencesItsOwnPkcs12ProtectionScheme() throws Exception {
        // Use two envelopes so the scan has to preserve separate protection links.
        Path root = Files.createDirectory(temp.resolve("keys"));
        writeEncryptedKey(root.resolve("a.pem"), PKCS8Generator.PBE_SHA1_3DES);
        writeEncryptedKey(root.resolve("b.pem"), PKCS8Generator.PBE_SHA1_RC2_40);

        // Scan both files together: merging the schemes would lose their OIDs and mix the ciphers.
        JsonNode report = directory(root);
        var components = byReference(report);
        assertPkcs12Protection(
                report, components, "a.pem", "3DES-168-CBC", PKCS8Generator.PBE_SHA1_3DES);
        assertPkcs12Protection(
                report, components, "b.pem", "RC2-40-CBC", PKCS8Generator.PBE_SHA1_RC2_40);
    }

    private static void writeEncryptedKey(Path file, ASN1ObjectIdentifier scheme) throws Exception {
        var key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair().getPrivate();
        var encryptor =
                new JcePKCSPBEOutputEncryptorBuilder(scheme)
                        .setProvider(new BouncyCastleProvider())
                        .build("test".toCharArray());

        try (var writer = new PemWriter(Files.newBufferedWriter(file))) {
            writer.writeObject(new JcaPKCS8Generator(key, encryptor));
        }
    }

    private static void assertPkcs12Protection(
            JsonNode report,
            Map<String, JsonNode> components,
            String file,
            String cipher,
            ASN1ObjectIdentifier oid) {
        // Resolve the protection scheme from the key in this file.
        JsonNode key = privateKey(components, file);
        JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        String schemeRef = material.at("/securedBy/algorithmRef").asText();
        JsonNode scheme = components.get(schemeRef);

        assertNotNull(scheme, file);
        assertEquals("PKCS12-" + cipher + "-SHA-1", scheme.path("name").asText(), file);
        assertEquals(oid.getId(), scheme.at("/cryptoProperties/oid").asText(), file);
        assertEquals(List.of(schemeRef), dependsOn(report, key), file);
        assertEquals(
                Set.of(
                        algorithm(components, cipher, "block-cipher").get("bom-ref").asText(),
                        algorithm(components, "SHA-1", "hash").get("bom-ref").asText()),
                Set.copyOf(dependsOn(report, scheme)),
                file);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void openSshKeysDependOnTheirOwnBcryptRounds(Version version) throws Exception {
        // Vary the cipher and bcrypt rounds and include an unprotected key.
        Path root = Files.createDirectory(temp.resolve("keys"));
        byte[] rounds16 = OpenSshKeys.bcryptOptions(16);
        Files.writeString(root.resolve("aes"), OpenSshKeys.pem("aes256-ctr", "bcrypt", rounds16));
        Files.writeString(
                root.resolve("backup"),
                OpenSshKeys.pem("aes256-ctr", "bcrypt", OpenSshKeys.bcryptOptions(64)));
        Files.writeString(
                root.resolve("chacha"),
                OpenSshKeys.pem("chacha20-poly1305@openssh.com", "bcrypt", rounds16));
        Files.writeString(root.resolve("plain"), OpenSshKeys.pem("none", "none", new byte[0]));

        // Index the reported OpenSSH keys by their original paths.
        JsonNode report = directory(root, version);
        var components = byReference(report);
        JsonNode ed25519 = algorithm(components, "Ed25519", "signature");
        var keys = new HashMap<String, JsonNode>();
        for (JsonNode component : components.values()) {
            JsonNode material = component.at("/cryptoProperties/relatedCryptoMaterialProperties");
            if ("OpenSSH".equals(material.path("format").asText())) {
                assertEquals(ed25519.get("bom-ref"), material.get("algorithmRef"));
                keys.put(location(component), component);
            }
        }

        // Check each protected key against its own cost parameters.
        assertEquals(Set.of("aes", "backup", "chacha", "plain"), keys.keySet());
        assertBcryptProtection(report, components, keys.get("aes"), "AES-256-CTR", 16);
        assertBcryptProtection(report, components, keys.get("backup"), "AES-256-CTR", 64);
        assertBcryptProtection(report, components, keys.get("chacha"), "ChaCha20-Poly1305", 16);

        // The plain key should have no protection relationship.
        JsonNode plain = keys.get("plain");
        assertFalse(plain.at("/cryptoProperties/relatedCryptoMaterialProperties").has("securedBy"));
        assertEquals(List.of(ed25519.get("bom-ref").asText()), dependsOn(report, plain));
    }

    private static void assertBcryptProtection(
            JsonNode report,
            Map<String, JsonNode> components,
            JsonNode key,
            String cipher,
            int rounds) {
        // Follow the key's cipher reference independently of its KDF dependency.
        JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        String cipherRef = material.at("/securedBy/algorithmRef").asText();
        assertEquals(cipher, components.get(cipherRef).get("name").asText());

        // Check the reported cost against the key's own bcrypt options.
        JsonNode kdf = algorithm(components, "bcrypt_pbkdf-" + rounds, "kdf");
        assertEquals(
                Integer.toString(rounds),
                kdf.at("/cryptoProperties/algorithmProperties/parameterSetIdentifier").asText());

        // The key owns the dependency because several keys can share a cipher.
        String kdfRef = kdf.get("bom-ref").asText();
        assertEquals(
                Set.of(material.get("algorithmRef").asText(), cipherRef, kdfRef),
                Set.copyOf(dependsOn(report, key)));
        assertFalse(dependsOn(report, components.get(cipherRef)).contains(kdfRef));
    }

    @Test
    void dsaSubjectAndPssIssuerResolveToTheirRespectiveKeyAlgorithms() throws Exception {
        // Use distinct subject, issuer and plain RSA keys to catch accidental merging.
        Path root = Files.createDirectory(temp.resolve("keys"));
        KeyPair subject = writePair(root, "dsa", "DSA", 2048);
        KeyPair issuer = writePair(root, "pss", "RSASSA-PSS", 3072);
        writePair(root, "rsa", "RSA", 2048);

        // Sign the DSA subject's certificate with the PSS issuer.
        Date now = new Date();
        var certificate =
                new JcaX509v3CertificateBuilder(
                                new X500Name("CN=issuer"),
                                BigInteger.ONE,
                                now,
                                new Date(now.getTime() + 86_400_000L),
                                new X500Name("CN=subject"),
                                subject.getPublic())
                        .build(
                                new JcaContentSignerBuilder("SHA256withRSAandMGF1")
                                        .setProvider(new BouncyCastleProvider())
                                        .build(issuer.getPrivate()));
        Files.write(root.resolve("subject.crt"), certificate.getEncoded());

        // Collect the key references reported for each file.
        var components = byReference(directory(root));
        var keys = new HashMap<String, JsonNode>();
        for (JsonNode component : components.values()) {
            JsonNode material = component.at("/cryptoProperties/relatedCryptoMaterialProperties");
            if (material.has("algorithmRef")) {
                keys.put(location(component), component);
            }
        }

        // Check key algorithms separately from the certificate signature.
        JsonNode dsa = algorithm(components, "DSA-2048", "signature");
        JsonNode pss = algorithm(components, "RSA-PSS-3072", "signature");
        assertEquals(X9ObjectIdentifiers.id_dsa.getId(), dsa.at("/cryptoProperties/oid").asText());
        assertEquals(
                PKCSObjectIdentifiers.id_RSASSA_PSS.getId(),
                pss.at("/cryptoProperties/oid").asText());
        assertKeys(keys, dsa, 2048, "dsa.pub", "dsa.key", "subject.crt");
        assertKeys(keys, pss, 3072, "pss.pub", "pss.key");
        assertKeys(keys, algorithm(components, "RSA-2048", "pke"), 2048, "rsa.pub", "rsa.key");

        // Verify the subject and issuer relationships on the certificate.
        JsonNode properties =
                components.values().stream()
                        .map(c -> c.at("/cryptoProperties/certificateProperties"))
                        .filter(JsonNode::isObject)
                        .findFirst()
                        .orElseThrow();
        assertEquals(keys.get("subject.crt").get("bom-ref"), properties.get("subjectPublicKeyRef"));

        // The unrestricted key names no hash. The certificate declares its signature parameters.
        JsonNode signature = algorithm(components, "RSA-PSS-SHA-256-MGF1-256-3072", "signature");
        assertEquals(signature.get("bom-ref"), properties.get("signatureAlgorithmRef"));

        // The JCA call identifies the same scheme, but supplies no issuer key size.
        if (!JAVA_BUNDLED) {
            return;
        }

        Path source = Files.createDirectory(temp.resolve("src"));
        Files.writeString(
                source.resolve("Sign.java"),
                """
                import java.security.Signature;
                class Sign {
                    Signature signer() throws Exception {
                        return Signature.getInstance("RSASSA-PSS");
                    }
                }
                """);

        var code = byReference(scan(new CodeScanner(), source, Version.VERSION_17));
        algorithm(code, "RSA-PSS", "signature");
    }

    private static JsonNode privateKey(Map<String, JsonNode> components, String file) {
        return components.values().stream()
                .filter(c -> file.equals(location(c)))
                .filter(c ->
                        "private-key"
                                .equals(
                                        c.at(
                                                        "/cryptoProperties/relatedCryptoMaterialProperties/type")
                                                .asText()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Missing private key: " + file));
    }

    private static JsonNode algorithm(
            Map<String, JsonNode> components, String name, String primitive) {
        JsonNode algorithm =
                components.values().stream()
                        .filter(c -> name.equals(c.path("name").asText()))
                        .findFirst()
                        .orElseThrow(() -> new AssertionError("Missing algorithm: " + name));

        assertEquals(
                primitive,
                algorithm.at("/cryptoProperties/algorithmProperties/primitive").asText());

        return algorithm;
    }

    private static void assertKeys(
            Map<String, JsonNode> keys, JsonNode algorithm, int bits, String... files) {
        for (String file : files) {
            JsonNode key = keys.get(file);
            assertNotNull(key, file);
            JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
            assertEquals(bits, material.path("size").asInt(), file);
            assertEquals(algorithm.get("bom-ref"), material.get("algorithmRef"), file);
        }
    }

    private static KeyPair writePair(Path root, String name, String algorithm, int bits)
            throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm);
        generator.initialize(bits);
        return writePair(root, name, generator);
    }

    private static KeyPair writePair(Path root, String name, KeyPairGenerator generator)
            throws Exception {
        KeyPair pair = generator.generateKeyPair();
        Files.write(root.resolve(name + ".pub"), pair.getPublic().getEncoded());
        Files.write(root.resolve(name + ".key"), pair.getPrivate().getEncoded());

        return pair;
    }
}
