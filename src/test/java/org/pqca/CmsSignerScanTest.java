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

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.annotation.Nonnull;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.cms.IssuerAndSerialNumber;
import org.bouncycastle.asn1.cms.SignedData;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.fixture.JsonWebKeys;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.file.image.ImageScanner;

class CmsSignerScanTest {
    private static final String MATERIAL = "/cryptoProperties/relatedCryptoMaterialProperties";
    private static final String CERTIFICATE = "/cryptoProperties/certificateProperties";
    @Nonnull @TempDir Path temp;

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void distinguishesContentAndCertificateSignaturesInBothScans(Version version) throws Exception {
        // Reproduce the CMS block of a JAR signed with a different hash from its certificate.
        var signer = signer("signer", "secp384r1", "SHA512withECDSA", false);
        var signed = sign(false, List.of(signer.certificate()), signer);
        var der = encode(signed, ASN1Encoding.DER);
        var control = Pkcs7Bundles.der(List.of(signer.certificate().toASN1Structure()));
        var report =
                both(
                        version,
                        Map.of(
                                "META-INF/SIGNER.EC",
                                der,
                                "certs.p7b",
                                control,
                                "copy.ber",
                                encode(signed, ASN1Encoding.BER),
                                "copy.pem",
                                ("before\n" + Pkcs7Bundles.pem("CMS", der))
                                        .getBytes(StandardCharsets.US_ASCII)));

        // Copies merge, while the certificate-only bundle contributes no signature evidence.
        var components = byReference(report);
        var signature = only(materials(report, "signature"));
        var digest = only(materials(report, "digest"));
        var certificate =
                only(
                        components.values().stream()
                                .filter(c -> c.at(CERTIFICATE).isObject())
                                .toList());
        assertEquals(4, certificate.at("/evidence/occurrences").size());
        for (var material : List.of(signature, digest)) {
            var hits = material.at("/evidence/occurrences");
            assertEquals(3, hits.size());
            assertEquals(
                    Set.of("META-INF/SIGNER.EC", "copy.ber", "copy.pem"),
                    Set.copyOf(hits.findValuesAsText("location")));
            assertEquals(List.of("2"), hits.findValuesAsText("line"));
            assertEquals("CMS", material.at(MATERIAL + "/format").asText());
            assertFalse(material.at(MATERIAL).has("value"));
        }

        // Each reference must resolve to the right role in both CycloneDX versions.
        var algorithm = algorithm(components, signature);
        assertEquals("ECDSA-secp384r1-SHA-512", algorithm.path("name").asText());
        assertEquals("SHA-512", algorithm(components, digest).path("name").asText());
        var issuerSignature =
                components.get(certificate.at(CERTIFICATE + "/signatureAlgorithmRef").asText());
        assertEquals("ECDSA-secp384r1-SHA-384", issuerSignature.path("name").asText());
        assertEquals(
                Set.of(ref(certificate), ref(digest), ref(algorithm)),
                Set.copyOf(dependsOn(report, signature)));
        assertEquals(List.of(ref(algorithm(components, digest))), dependsOn(report, digest));
        if (version == Version.VERSION_17) {
            assertEquals(
                    Map.of(
                            "signer",
                            ref(certificate),
                            "digest",
                            ref(digest),
                            "algorithm",
                            ref(algorithm)),
                    links(signature));
        } else {
            assertTrue(report.findValues("relatedCryptographicAssets").isEmpty());
        }
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void resolvesSigningCurvesFromMatchingCertificatesAcrossFiles(Version version)
            throws Exception {
        // Include both identifier choices, a later certificate, and a missing certificate.
        var small = signer("small", "secp256r1", "SHA512withECDSA", true);
        var large = signer("large", "secp521r1", "SHA512withECDSA", false);
        var absent = signer("absent", "secp256r1", "SHA256withECDSA", false);

        // A P-521 issuer certifies the P-384 key that signs the document.
        var leaf = JsonWebKeys.pair("secp384r1");
        var issued = JsonWebKeys.certificate(leaf, "other", large.key(), "large");
        var other = new Signer(leaf, issued, "SHA256withECDSA", false);
        var signed =
                sign(
                        true,
                        List.of(large.certificate(), other.certificate()),
                        small,
                        large,
                        other,
                        absent);
        var files =
                Map.of(
                        "a.p7s",
                        encode(signed, ASN1Encoding.DER),
                        "z.cer",
                        small.certificate().getEncoded());
        var report = both(version, files);
        var components = byReference(report);
        assertEquals(4, materials(report, "signature").size());
        assertEquals(4, materials(report, "digest").size());

        // The same hash does not imply the same key. Unknown curves stay unknown.
        var byAlgorithm =
                materials(report, "signature").stream()
                        .collect(
                                Collectors.toMap(
                                        s -> algorithm(components, s).path("name").asText(),
                                        s -> s));
        assertEquals(
                Set.of(
                        "ECDSA-secp256r1-SHA-512",
                        "ECDSA-secp521r1-SHA-512",
                        "ECDSA-secp384r1-SHA-256",
                        "ECDSA-SHA-256"),
                byAlgorithm.keySet());

        // A certificate in another file supplies the curve while the signature keeps its source.
        var external = byAlgorithm.get("ECDSA-secp256r1-SHA-512");
        assertEquals("a.p7s", location(external));
        assertEquals("z.cer", location(only(dependencies(report, external, CERTIFICATE))));
        assertEquals(
                "secp256r1",
                algorithm(components, external)
                        .at("/cryptoProperties/algorithmProperties/curve")
                        .asText());
        assertEquals(
                HexFormat.of().withUpperCase().formatHex(small.keyId()),
                property(external, "cbomkit:signerSubjectKeyIdentifier"));

        // An unmatched identifier still provides issuer and serial number.
        var missing = byAlgorithm.get("ECDSA-SHA-256");
        assertEquals("CN=absent", property(missing, "cbomkit:signerIssuer"));
        assertEquals("0ABC", property(missing, "cbomkit:signerSerialNumber"));
        assertTrue(dependencies(report, missing, CERTIFICATE).isEmpty());
        assertFalse(
                algorithm(components, missing)
                        .at("/cryptoProperties/algorithmProperties")
                        .has("curve"));

        // The signing certificate keeps its issuer link and its issuer's signing curve.
        var leafSignature = byAlgorithm.get("ECDSA-secp384r1-SHA-256");
        var certificate = only(dependencies(report, leafSignature, CERTIFICATE));
        var issuer = only(dependencies(report, certificate, CERTIFICATE));
        assertEquals("CN=large", issuer.at(CERTIFICATE + "/subjectName").asText());
        var issuerAlgorithm =
                components.get(certificate.at(CERTIFICATE + "/signatureAlgorithmRef").asText());
        assertEquals("ECDSA-secp521r1-SHA-256", issuerAlgorithm.path("name").asText());

        // Encapsulated content must stay out of the report.
        assertFalse(report.toString().contains(CONTENT));
        assertFalse(
                report.toString()
                        .contains(
                                Base64.getEncoder()
                                        .encodeToString(CONTENT.getBytes(StandardCharsets.UTF_8))));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aDamagedTimestampDoesNotHideTheSignerOrOtherTokens(boolean externalCertificate)
            throws Exception {
        // Two signatures share a container. Only the first has a time stamp.
        var first = signer("one", "secp256r1", "SHA256withECDSA", false);
        var second = signer("two", "secp256r1", "SHA256withECDSA", false);
        var signed = sign(false, List.of(), first, second);
        var original = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var authority = timestampAuthority();
        var token = timestampToken(original, authority, false);

        // Include both a malformed attribute and a malformed value alongside the real token.
        var stamped =
                withUnsignedAttributes(
                        original, new DERSequence(), timestamps(new DERSequence(), token));
        var bytes = replaceSigners(signed, stamped, signed.getSignerInfos().getObjectAt(1));
        var files = new HashMap<String, byte[]>();
        files.put("doc.p7s", bytes);
        if (externalCertificate) {
            files.put("tsa.cer", authority.certificate().getEncoded());
        }
        var report = both(Version.VERSION_17, files);
        var components = byReference(report);
        assertEquals(3, materials(report, "signature").size());
        assertEquals(4, materials(report, "digest").size());

        // The authority's identifier is available even when its certificate is missing.
        var timestamp = only(materials(report, "token"));
        var tsa = components.get(links(timestamp).get("signature"));
        assertEquals("CN=TSA", property(tsa, "cbomkit:signerIssuer"));
        var scheme = algorithm(components, tsa).path("name").asText();
        if (externalCertificate) {
            assertEquals("tsa.cer", location(components.get(links(tsa).get("signer"))));
            assertEquals("ECDSA-secp384r1-SHA-384", scheme);
        } else {
            assertFalse(links(tsa).containsKey("signer"));
            assertEquals("ECDSA-SHA-384", scheme);
        }

        // The imprint and document digest remain separate even with the same hash algorithm.
        var document =
                only(
                        materials(report, "signature").stream()
                                .filter(s -> links(s).containsKey("timestamp"))
                                .toList());
        assertEquals(ref(timestamp), links(document).get("timestamp"));
        var issuer = IssuerAndSerialNumber.getInstance(original.getSID().getId()).getName();
        assertEquals(issuer.toString(), property(document, "cbomkit:signerIssuer"));
        assertNotEquals(links(document).get("digest"), links(timestamp).get("digest"));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void separatesDocumentImprintAndTimestampAlgorithms(Version version) throws Exception {
        // SHA-512 covers the document, SHA-256 its signature, and SHA-384 the token content.
        var signer = signer("document", "secp256r1", "SHA512withECDSA", true);
        var signed = sign(true, List.of(signer.certificate()), signer);
        var original = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var token = timestampToken(original, timestampAuthority(), true);
        var encoded = replaceSigners(signed, withUnsignedAttributes(original, timestamps(token)));
        var pem = "before\n" + Pkcs7Bundles.pem("CMS", encoded);
        var report =
                both(
                        version,
                        Map.of(
                                "doc.p7s",
                                encoded,
                                "copy.pem",
                                pem.getBytes(StandardCharsets.US_ASCII)));
        var errors = new JsonParser().validate(report, version);
        assertTrue(errors.isEmpty(), errors::toString);

        // Resolve the links through dependencies, which are present in both schema versions.
        var components = byReference(report);
        assertEquals(2, materials(report, "signature").size());
        assertEquals(3, materials(report, "digest").size());
        var timestamp = only(materials(report, "token"));
        assertEquals("RFC 3161", timestamp.at(MATERIAL + "/format").asText());
        assertFalse(timestamp.at(MATERIAL).has("algorithmRef"));
        var document =
                only(
                        materials(report, "signature").stream()
                                .filter(s -> dependsOn(report, s).contains(ref(timestamp)))
                                .toList());
        var content = linkedMaterial(report, document, "digest");
        var imprint = linkedMaterial(report, timestamp, "digest");
        var tsa = linkedMaterial(report, timestamp, "signature");
        var tokenDigest = linkedMaterial(report, tsa, "digest");
        assertEquals(
                "ECDSA-secp256r1-SHA-512", algorithm(components, document).path("name").asText());
        assertEquals("SHA-512", algorithm(components, content).path("name").asText());
        assertEquals("SHA-256", algorithm(components, imprint).path("name").asText());
        assertEquals("ECDSA-secp384r1-SHA-384", algorithm(components, tsa).path("name").asText());
        assertEquals("SHA-384", algorithm(components, tokenDigest).path("name").asText());

        // Each signature refers to its own certificate. The token links the imprint and TSA.
        var docCert = only(dependencies(report, document, CERTIFICATE));
        var tsaCert = only(dependencies(report, tsa, CERTIFICATE));
        assertEquals("CN=document", docCert.at(CERTIFICATE + "/subjectName").asText());
        assertEquals("CN=TSA", tsaCert.at(CERTIFICATE + "/subjectName").asText());
        assertEquals(Set.of(ref(imprint), ref(tsa)), Set.copyOf(dependsOn(report, timestamp)));
        if (version == Version.VERSION_17) {
            assertEquals(ref(timestamp), links(document).get("timestamp"));
            assertEquals(Map.of("digest", ref(imprint), "signature", ref(tsa)), links(timestamp));
            assertEquals(ref(tsaCert), links(tsa).get("signer"));
            assertEquals(ref(tokenDigest), links(tsa).get("digest"));
        } else {
            assertTrue(report.findValues("relatedCryptographicAssets").isEmpty());
        }

        // Copies merge without losing their source locations or confusing the three digests.
        for (var material : List.of(document, content, timestamp, imprint, tsa, tokenDigest)) {
            var hits = material.at("/evidence/occurrences");
            assertEquals(2, hits.size());
            assertEquals(
                    Set.of("doc.p7s", "copy.pem"), Set.copyOf(hits.findValuesAsText("location")));
            assertEquals(List.of("2"), hits.findValuesAsText("line"));
            assertFalse(material.at(MATERIAL).has("value"));
        }

        // The two signer roles have distinct evidence labels for signatures and digests.
        assertEquals(
                "CMS signature", document.at("/evidence/occurrences/0/additionalContext").asText());
        assertEquals(
                "CMS content digest",
                content.at("/evidence/occurrences/0/additionalContext").asText());
        assertEquals(
                "RFC 3161 message imprint",
                imprint.at("/evidence/occurrences/0/additionalContext").asText());
        assertEquals(
                "RFC 3161 token signature",
                tsa.at("/evidence/occurrences/0/additionalContext").asText());
        assertEquals(
                "RFC 3161 token content digest",
                tokenDigest.at("/evidence/occurrences/0/additionalContext").asText());

        // Keep the entire token, imprint value and authority signature bytes out of the CBOM.
        String json = report.toString();
        var inner = SignedData.getInstance(token.getContent());
        var authoritySignature = SignerInfo.getInstance(inner.getSignerInfos().getObjectAt(0));
        var hash =
                MessageDigest.getInstance("SHA-256")
                        .digest(original.getEncryptedDigest().getOctets());
        for (byte[] bytes :
                List.of(
                        token.getEncoded(),
                        hash,
                        authoritySignature.getEncryptedDigest().getOctets())) {
            assertFalse(json.contains(Base64.getEncoder().encodeToString(bytes)));
            assertFalse(json.contains(HexFormat.of().withUpperCase().formatHex(bytes)));
        }
    }

    @Test
    void aMalformedSignerDoesNotHideItsSiblingsOrExposeContent() throws Exception {
        // Use two hashes to catch assignments based on the outer digestAlgorithms set.
        var ec = signer("EC", "secp256r1", "SHA512withECDSA", false);
        var rsa = signer("RSA", "RSA", "SHA256withRSA", true);
        var signed = sign(true, List.of(rsa.certificate(), ec.certificate()), ec, rsa);
        var first = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var last = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(1));
        var broken = new DERSequence(new ASN1Integer(1));
        byte[] mixed = replaceSigners(signed, first, broken, last);
        var report =
                both(
                        Version.VERSION_17,
                        Map.of("signed", mixed, "broken.p7s", replaceSigners(signed, broken)));
        var components = byReference(report);
        assertEquals(2, materials(report, "signature").size());
        assertEquals(2, materials(report, "digest").size());

        // Both valid signers keep their own digest and certificate.
        for (var signature : materials(report, "signature")) {
            var name = algorithm(components, signature).path("name").asText();
            boolean isRsa = name.startsWith("RSA");
            assertEquals(isRsa ? "RSA-PKCS1-1.5-SHA-256-2048" : "ECDSA-secp256r1-SHA-512", name);
            assertEquals(List.of("signed"), signature.findValuesAsText("location"));
            var cert = components.get(links(signature).get("signer"));
            assertEquals(
                    isRsa ? "CN=RSA" : "CN=EC", cert.at(CERTIFICATE + "/subjectName").asText());
            assertEquals(2, cert.at("/evidence/occurrences").size());
            var digest = components.get(links(signature).get("digest"));
            assertEquals(
                    isRsa ? "SHA-256" : "SHA-512",
                    algorithm(components, digest).path("name").asText());
        }

        // The scanner only reports metadata.
        String json = report.toString();
        assertFalse(json.contains(CONTENT));
        for (var signer : List.of(first, last)) {
            assertFalse(
                    json.contains(
                            Base64.getEncoder()
                                    .encodeToString(signer.getEncryptedDigest().getOctets())));
        }
    }

    @Test
    void detachedSignaturesWithoutCertificatesKeepTheirSourceAndIdentifier() throws Exception {
        // Exercise the alternate PEM labels and the embedded-field path without any certificate.
        var signer = signer("external", "secp256r1", "SHA512withECDSA", true);
        var der = encode(sign(false, List.of(), signer), ASN1Encoding.DER);
        String secret =
                "apiVersion: v1\nkind: Secret\ndata:\n  signature: "
                        + Base64.getEncoder().encodeToString(der)
                        + "\n";
        var report =
                both(
                        Version.VERSION_17,
                        Map.of(
                                "secret.yaml", secret.getBytes(StandardCharsets.UTF_8),
                                "a.pem",
                                        Pkcs7Bundles.pem("PKCS7", der)
                                                .getBytes(StandardCharsets.US_ASCII),
                                "b.pem",
                                        Pkcs7Bundles.pem("CERTIFICATE", der)
                                                .getBytes(StandardCharsets.US_ASCII)));

        // The packet alone does not establish a signing curve.
        var signature = only(materials(report, "signature"));
        assertEquals(
                "ECDSA-SHA-512", algorithm(byReference(report), signature).path("name").asText());
        assertEquals(Set.of("algorithm", "digest"), links(signature).keySet());
        assertEquals(
                HexFormat.of().withUpperCase().formatHex(signer.keyId()),
                property(signature, "cbomkit:signerSubjectKeyIdentifier"));
        assertEquals(
                Set.of("a.pem:1", "b.pem:1", "secret.yaml:4"),
                signature
                        .at("/evidence/occurrences")
                        .valueStream()
                        .map(hit -> hit.path("location").asText() + ":" + hit.path("line").asText())
                        .collect(Collectors.toSet()));
        assertFalse(report.toString().contains("credential@"));
    }

    @Test
    void conflictingCertificatesCannotSupplyASigningCurve() throws Exception {
        // Both certificates have the same issuer and serial but different keys.
        var signer = signer("ambiguous", "secp256r1", "SHA512withECDSA", false);
        var other = signer("ambiguous", "secp384r1", "SHA512withECDSA", false);
        var signed = sign(false, List.of(signer.certificate(), other.certificate()), signer);
        var report =
                both(Version.VERSION_17, Map.of("ambiguous.p7s", encode(signed, ASN1Encoding.DER)));

        // Preserve the signature without selecting a certificate by traversal order.
        var signature = only(materials(report, "signature"));
        assertFalse(links(signature).containsKey("signer"));
        assertEquals(
                "ECDSA-SHA-512", algorithm(byReference(report), signature).path("name").asText());
    }

    @Test
    void reportsDistinctDeclarationsEvenWhenTheSignatureBytesAreTheSame() throws Exception {
        // Keep the original identifier and signature bytes, but change the declared schemes.
        var rsa = signer("signer", "RSA", "SHA256withRSA", false);
        var signed = sign(false, List.of(rsa.certificate()), rsa);
        var original = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var dsa =
                withAlgorithms(
                        original,
                        original.getDigestAlgorithm(),
                        new AlgorithmIdentifier(X9ObjectIdentifiers.id_dsa));
        var unknown =
                withAlgorithms(
                        original,
                        new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.2.3.4.5")),
                        new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.2.3.4.6")));

        // Report the identifiers as supplied, without copying an RSA size onto DSA.
        var bytes = replaceSigners(signed, original, dsa, unknown);
        var report = both(Version.VERSION_17, Map.of("claims.p7s", bytes));
        var components = byReference(report);
        var hashes = new HashMap<String, String>();
        for (var signature : materials(report, "signature")) {
            var digest = components.get(links(signature).get("digest"));
            hashes.put(
                    algorithm(components, signature).required("name").asText(),
                    algorithm(components, digest).required("name").asText());
        }
        assertEquals(
                Map.of(
                        "RSA-PKCS1-1.5-SHA-256-2048",
                        "SHA-256",
                        "DSA-SHA-256",
                        "SHA-256",
                        "1.2.3.4.6",
                        "1.2.3.4.5"),
                hashes);
    }

    private JsonNode both(Version version, Map<String, byte[]> files) throws Exception {
        // Use the same relative paths in the directory and image.
        Path root = Files.createDirectory(temp.resolve("root"));
        for (var entry : files.entrySet()) {
            Path file = root.resolve(entry.getKey());
            Files.createDirectories(file.getParent());
            Files.write(file, entry.getValue());
        }
        Path layout = temp.resolve("layout");
        OciImages.write(layout, files);

        // Compare all components, evidence and links after normalizing generated references.
        var report = directory(root, version);
        var image = scan(new ImageScanner(), layout, version);
        assertEquals(graph(report), graph(image));
        return report;
    }

    private static List<JsonNode> materials(JsonNode report, String type) {
        return report.path("components")
                .valueStream()
                .filter(c -> type.equals(c.at(MATERIAL + "/type").asText()))
                .toList();
    }

    private static List<JsonNode> dependencies(JsonNode report, JsonNode component, String path) {
        var components = byReference(report);
        return dependsOn(report, component).stream()
                .map(components::get)
                .filter(c -> c.at(path).isObject())
                .toList();
    }

    private static JsonNode linkedMaterial(JsonNode report, JsonNode owner, String type) {
        return only(
                dependencies(report, owner, MATERIAL).stream()
                        .filter(c -> type.equals(c.at(MATERIAL + "/type").asText()))
                        .toList());
    }

    private static JsonNode algorithm(Map<String, JsonNode> components, JsonNode material) {
        return components.get(material.at(MATERIAL + "/algorithmRef").asText());
    }

    private static Map<String, String> links(JsonNode signature) {
        return signature
                .at(MATERIAL + "/relatedCryptographicAssets")
                .valueStream()
                .collect(
                        Collectors.toMap(
                                link -> link.required("type").asText(),
                                link -> link.required("ref").asText()));
    }

    private static String property(JsonNode signature, String name) {
        return only(signature
                        .path("properties")
                        .valueStream()
                        .filter(p -> name.equals(p.path("name").asText()))
                        .toList())
                .required("value")
                .asText();
    }

    private static String ref(JsonNode component) {
        return component.required("bom-ref").asText();
    }

    private static <T> T only(List<T> items) {
        assertEquals(1, items.size(), items::toString);
        return items.getFirst();
    }
}
