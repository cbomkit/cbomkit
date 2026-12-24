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
import static org.pqca.fixture.CmsSignatures.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import java.util.stream.Collectors;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
import jdk.security.jarsigner.JarSigner;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.pqca.fixture.Pkcs7Bundles;

class JarSignatureScanTest {
    @TempDir Path temp;

    @ParameterizedTest
    @CsvSource({
        "VERSION_16, SHA-512",
        "VERSION_17, SHA-512",
        "VERSION_16, SHA-256",
        "VERSION_17, SHA-256"
    })
    void distinguishesManifestContentAndCertificateAlgorithms(Version version, String manifestHash)
            throws Exception {
        // JDK jarsigner writes both a whole-manifest digest and a main-attributes digest.
        var files = signedJar(manifestHash);
        var report = directoryAndImage(temp, version, files);
        var errors = new JsonParser().validate(report, version);
        assertTrue(errors.isEmpty(), errors::toString);
        var components = byReference(report);
        var signature = only(materials(report, "signature"));
        assertEquals("META-INF/SIGNER.EC", location(signature));
        assertEquals(
                "ECDSA-secp384r1-SHA-512", algorithm(components, signature).path("name").asText());
        var certificate =
                only(dependencies(report, signature, "/cryptoProperties/certificateProperties"));
        var issuerRef =
                certificate.at("/cryptoProperties/certificateProperties/signatureAlgorithmRef");
        assertEquals(
                "ECDSA-secp384r1-SHA-384",
                components.get(issuerRef.asText()).path("name").asText());

        // The two digest components remain distinct even when they use the same algorithm.
        var digests = materials(report, "digest");
        assertEquals(2, digests.size());
        var content =
                only(
                        digests.stream()
                                .filter(d -> location(d).equals(location(signature)))
                                .toList());
        var manifest =
                only(
                        digests.stream()
                                .filter(d -> location(d).equals("META-INF/SIGNER.SF"))
                                .toList());
        assertEquals("SHA-512", algorithm(components, content).path("name").asText());
        assertEquals(manifestHash, algorithm(components, manifest).path("name").asText());
        assertEquals("JAR", manifest.at(MATERIAL + "/format").asText());
        var refs = Set.of(ref(content), ref(manifest));
        assertTrue(dependsOn(report, signature).containsAll(refs));
        if (version == Version.VERSION_17) {
            assertEquals(
                    refs,
                    signature
                            .at(MATERIAL + "/relatedCryptographicAssets")
                            .valueStream()
                            .filter(link -> link.path("type").asText().equals("digest"))
                            .map(link -> link.path("ref").asText())
                            .collect(Collectors.toSet()));
        }

        // Evidence points to the start of the declaration, including a folded SHA-512 value.
        var sf = files.get("META-INF/SIGNER.SF");
        String header = manifestHash + "-Digest-Manifest";
        var lines = new String(sf, StandardCharsets.UTF_8).lines().toList();
        int line = manifest.at("/evidence/occurrences/0/line").asInt();
        assertTrue(lines.get(line - 1).startsWith(header + ": "));
        assertEquals(
                "JAR manifest digest",
                manifest.at("/evidence/occurrences/0/additionalContext").asText());
        String value =
                new Manifest(new ByteArrayInputStream(sf)).getMainAttributes().getValue(header);
        assertFalse(report.toString().contains(value));
        assertFalse(manifest.at(MATERIAL).has("value"));
    }

    @Test
    void pairsByDirectoryAndNameAndSkipsTheTimeStampAuthority() throws Exception {
        // Two document signers and one authority share a block and its source location.
        var signed =
                sign(
                        false,
                        List.of(),
                        signer("one", "RSA", "SHA256withRSA", false),
                        signer("two", "RSA", "SHA256withRSA", false));
        var first = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var token = timestampToken(first, timestampAuthority(), false);
        var block =
                replaceSigners(
                        signed,
                        withUnsignedAttributes(first, timestamps(token)),
                        signed.getSignerInfos().getObjectAt(1));

        // A bad declaration between two readable hashes leaves both intact.
        var sf =
                signatureFile(
                        "SHA-256-Digest-Manifest: "
                                + hash(32)
                                + "\n"
                                + "SHA-384-Digest-Manifest: invalid!\n"
                                + "SHA-512-Digest-Manifest: "
                                + hash(64));
        var report =
                directoryAndImage(
                        temp,
                        Version.VERSION_17,
                        Map.of(
                                "app/META-INF/ALICE.RSA", block,
                                "app/META-INF/alice.sf", sf,
                                "app/META-INF/BOB.SF", sf,
                                "other/META-INF/ALICE.SF", sf));
        var manifestDigests =
                materials(report, "digest").stream()
                        .filter(d -> d.at(MATERIAL + "/format").asText().equals("JAR"))
                        .toList();
        assertEquals(2, manifestDigests.size());
        for (var digest : manifestDigests) {
            assertEquals("app/META-INF/alice.sf", location(digest));
            assertEquals(1, digest.at("/evidence/occurrences").size());
        }

        // A single declaration is shared by the two signers of this .SF file.
        var tsa =
                only(
                        dependencies(report, only(materials(report, "token")), MATERIAL).stream()
                                .filter(m -> m.at(MATERIAL + "/type").asText().equals("signature"))
                                .toList());
        assertEquals(3, materials(report, "signature").size());
        for (var signature : materials(report, "signature")) {
            for (var digest : manifestDigests) {
                assertEquals(
                        !signature.equals(tsa), dependsOn(report, signature).contains(ref(digest)));
            }
        }
    }

    @Test
    void keepsSameNamedSignersInDifferentJarsSeparate() throws Exception {
        // Two unpacked JARs use the same signer name with different signature blocks.
        var first = signer("first", "DSA", "SHA256withDSA", false);
        var second = signer("second", "secp256r1", "SHA256withECDSA", false);
        var report =
                directoryAndImage(
                        temp,
                        Version.VERSION_17,
                        Map.of(
                                "first/META-INF/SIGNER.dsa",
                                        encode(sign(false, List.of(), first), ASN1Encoding.DER),
                                "first/META-INF/signer.SF",
                                        signatureFile("SHA-384-Digest-Manifest: " + hash(48)),
                                "second/META-INF/SIGNER.EC",
                                        encode(sign(false, List.of(), second), ASN1Encoding.DER),
                                "second/META-INF/SIGNER.SF",
                                        signatureFile("SHA-512-Digest-Manifest: " + hash(64))));

        // Each signature depends on the declaration from its own META-INF directory.
        assertEquals(2, materials(report, "signature").size());
        for (var signature : materials(report, "signature")) {
            var manifest =
                    only(
                            dependencies(report, signature, MATERIAL).stream()
                                    .filter(d -> d.at(MATERIAL + "/format").asText().equals("JAR"))
                                    .toList());
            assertEquals(
                    Path.of(location(signature)).getParent(),
                    Path.of(location(manifest)).getParent());
        }
    }

    @Test
    void unsignedAndMalformedInputsDoNotCreateManifestDigests() throws Exception {
        // A manifest, an unpaired .SF file and a certificate bundle supply no document signature.
        var signer = signer("signer", "secp256r1", "SHA256withECDSA", false);
        var sf = signatureFile("SHA-256-Digest-Manifest: " + hash(32));
        var certificates = Pkcs7Bundles.der(List.of(signer.certificate().toASN1Structure()));
        var block = encode(sign(false, List.of(), signer), ASN1Encoding.DER);
        var report =
                directoryAndImage(
                        temp,
                        Version.VERSION_17,
                        Map.of(
                                "unsigned/META-INF/MANIFEST.MF",
                                        "Manifest-Version: 1.0\n\n"
                                                .getBytes(StandardCharsets.UTF_8),
                                "META-INF/ORPHAN.SF", sf,
                                "META-INF/CERT.SF", sf,
                                "META-INF/CERT.RSA", certificates,
                                "META-INF/BROKEN.SF", sf,
                                "META-INF/BROKEN.EC", new byte[] {0x30, 0},
                                "META-INF/SIGNER.SF",
                                        signatureFile("SHA-256-Digest-Manifest: broken"),
                                "META-INF/SIGNER.EC", block));

        // A malformed .SF file does not hide the independently readable CMS block.
        assertEquals("META-INF/SIGNER.EC", location(only(materials(report, "signature"))));
        assertEquals("CMS", only(materials(report, "digest")).at(MATERIAL + "/format").asText());
    }

    private Map<String, byte[]> signedJar(String manifestHash) throws Exception {
        // Create the input outside both scan targets and sign it with the JDK.
        var path = temp.resolve("unsigned.jar");
        try (var jar = new JarOutputStream(Files.newOutputStream(path))) {
            jar.putNextEntry(new JarEntry("a.txt"));
            jar.write(CONTENT.getBytes(StandardCharsets.UTF_8));
        }
        var signer = signer("signer", "secp384r1", "SHA512withECDSA", false);
        var factory = CertificateFactory.getInstance("X.509");
        var cert =
                factory.generateCertificate(
                        new ByteArrayInputStream(signer.certificate().getEncoded()));
        var jarSigner =
                new JarSigner.Builder(
                                signer.key().getPrivate(), factory.generateCertPath(List.of(cert)))
                        .signerName("SIGNER")
                        .signatureAlgorithm(signer.algorithm())
                        .digestAlgorithm(manifestHash)
                        .build();
        var bytes = new ByteArrayOutputStream();
        try (var input = new ZipFile(path.toFile())) {
            jarSigner.sign(input, bytes);
        }

        // Supply the unpacked entries without invoking JAR verification.
        var files = new HashMap<String, byte[]>();
        try (var jar = new ZipInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            for (var entry = jar.getNextEntry(); entry != null; entry = jar.getNextEntry()) {
                files.put(entry.getName(), jar.readAllBytes());
            }
        }
        return files;
    }

    private static byte[] signatureFile(String headers) {
        return ("Signature-Version: 1.0\n" + headers + "\n\n").getBytes(StandardCharsets.UTF_8);
    }

    private static String hash(int length) {
        return Base64.getEncoder().encodeToString(new byte[length]);
    }
}
