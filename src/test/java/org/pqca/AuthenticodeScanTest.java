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
import static org.pqca.fixture.PeImages.*;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.ContentInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.DigestInfo;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

class AuthenticodeScanTest {
    private static final String CERTIFICATE = "/cryptoProperties/certificateProperties";
    private static final String EVIDENCE = "/evidence/occurrences/0/additionalContext";
    @TempDir Path temp;

    @ParameterizedTest
    @CsvSource({"VERSION_16, false", "VERSION_17, false", "VERSION_16, true", "VERSION_17, true"})
    void reportsPeAndCmsDigestsSeparatelyFromTheCertificate(Version version, boolean plus)
            throws Exception {
        // A renamed copy is still a PE image, even when it has an apparent JAR companion.
        var signer = signer("publisher", "secp384r1", "SHA512withECDSA", false);
        var signed = signed(plus, "SHA-512", signer);
        var bytes = image(plus, encode(signed, ASN1Encoding.DER));
        String sf =
                "Signature-Version: 1.0\nSHA-256-Digest-Manifest: "
                        + Base64.getEncoder().encodeToString(new byte[32])
                        + "\n\n";
        var report =
                directoryAndImage(
                        temp,
                        version,
                        Map.of(
                                "bin/app.exe",
                                bytes,
                                "META-INF/APP.EC",
                                bytes,
                                "META-INF/APP.SF",
                                sf.getBytes(StandardCharsets.UTF_8),
                                "unsigned.dll",
                                image(plus),
                                "truncated.exe",
                                Arrays.copyOf(bytes, bytes.length - 1),
                                "broken.exe",
                                image(plus, new byte[] {0x30, 0x10, 0})));
        var errors = new JsonParser().validate(report, version);
        assertTrue(errors.isEmpty(), errors::toString);
        assertEquals(List.of("META-INF/APP.EC", "bin/app.exe"), locations(report));

        // The subject key supplies the curve. The issuer's signature uses another hash.
        var components = byReference(report);
        var signature = only(materials(report, "signature"));
        assertEquals("Authenticode CMS signature", signature.at(EVIDENCE).asText());
        assertEquals("CN=publisher", property(signature, "cbomkit:signerIssuer"));
        assertEquals("0ABC", property(signature, "cbomkit:signerSerialNumber"));
        assertEquals(
                "ECDSA-secp384r1-SHA-512", algorithm(components, signature).path("name").asText());
        var certificate = only(dependencies(report, signature, CERTIFICATE));
        var issuer =
                components.get(certificate.at(CERTIFICATE + "/signatureAlgorithmRef").asText());
        assertEquals("ECDSA-secp384r1-SHA-384", issuer.path("name").asText());

        // Two declarations with the same algorithm must keep separate evidence and references.
        var digests = materials(report, "digest");
        assertEquals(2, digests.size());
        assertEquals(
                Set.of("Authenticode PE file digest", "Authenticode CMS content digest"),
                digests.stream().map(d -> d.at(EVIDENCE).asText()).collect(Collectors.toSet()));
        for (var digest : digests) {
            assertEquals("SHA-512", algorithm(components, digest).path("name").asText());
            assertTrue(dependsOn(report, signature).contains(ref(digest)));
        }
        if (version == Version.VERSION_17) {
            assertEquals(Set.of(ref(certificate)), targets(signature, "signer"));
            assertEquals(
                    Set.of(ref(digests.getFirst()), ref(digests.getLast())),
                    targets(signature, "digest"));
        }

        // A copy adds a location without exposing any signed data or digest and signature values.
        for (var material : List.of(signature, digests.getFirst(), digests.getLast())) {
            var hits = material.at("/evidence/occurrences");
            assertEquals(2, hits.size());
            assertEquals(
                    Set.of("META-INF/APP.EC", "bin/app.exe"),
                    Set.copyOf(hits.findValuesAsText("location")));
            assertFalse(material.at(MATERIAL).has("value"));
        }
        var indirect = ASN1Sequence.getInstance(signed.getEncapContentInfo().getContent());
        var hash = DigestInfo.getInstance(indirect.getObjectAt(1));
        String json = report.toString();
        assertFalse(json.contains(CONTENT));
        for (byte[] value :
                List.of(
                        indirect.getEncoded(),
                        hash.getDigest(),
                        firstSigner(signed).getEncryptedDigest().getOctets())) {
            assertFalse(json.contains(Base64.getEncoder().encodeToString(value)));
            assertFalse(json.contains(HexFormat.of().withUpperCase().formatHex(value)));
        }
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void keepsEachEntryAndDirectNestedSignatureWithItsOwnDigestsAndTimeStamp(Version version)
            throws Exception {
        // The nested signature carries a Microsoft RFC 3161 token and a deeper, out-of-scope
        // signature.
        var inner =
                signed(true, "SHA-384", signer("nested", "secp256r1", "SHA256withECDSA", false));
        var deeper =
                signed(true, "SHA-512", signer("deeper", "secp256r1", "SHA256withECDSA", false));
        var token = timestampToken(firstSigner(inner), timestampAuthority(), true);
        var timestamp =
                new Attribute(new ASN1ObjectIdentifier("1.3.6.1.4.1.311.3.3.1"), new DERSet(token));
        var stamped =
                withUnsignedAttributes(
                        firstSigner(inner),
                        timestamp,
                        nested(ContentInfo.getInstance(encode(deeper, ASN1Encoding.DER))));
        var nestedSignature = ContentInfo.getInstance(replaceSigners(inner, stamped));

        // Ignore an unrelated countersignature and skip damaged siblings at every level.
        var outer = signed(true, "SHA-256", signer("outer", "RSA", "SHA256withRSA", false));
        var legacy =
                new Attribute(
                        PKCSObjectIdentifiers.pkcs_9_at_counterSignature,
                        new DERSet(firstSigner(deeper)));
        var primary =
                withUnsignedAttributes(
                        firstSigner(outer), legacy, nested(new DERSequence(), nestedSignature));
        var second =
                signed(true, "SHA-512", signer("second", "secp256r1", "SHA512withECDSA", true));
        var bytes =
                image(
                        true,
                        replaceSigners(outer, new DERSequence(), primary),
                        new byte[] {0x30, 0x7f},
                        encode(second, ASN1Encoding.DER));
        var report = directoryAndImage(temp, version, Map.of("driver.sys", bytes));
        assertEquals(4, materials(report, "signature").size());
        assertEquals(8, materials(report, "digest").size());
        assertFalse(report.toString().contains("CN=deeper"));

        // Only the nested signature links to the token. Its TSA has no PE file digest.
        var stamp = only(materials(report, "token"));
        var tsa = linkedMaterial(report, stamp, "signature");
        assertEquals("CN=TSA", property(tsa, "cbomkit:signerIssuer"));
        assertEquals(
                "RFC 3161 token content digest",
                linkedMaterial(report, tsa, "digest").at(EVIDENCE).asText());
        assertEquals(
                "RFC 3161 message imprint",
                linkedMaterial(report, stamp, "digest").at(EVIDENCE).asText());
        var components = byReference(report);
        var hashes = Map.of("CN=outer", "SHA-256", "CN=nested", "SHA-384", "CN=second", "SHA-512");
        for (var signature : materials(report, "signature")) {
            var cert = only(dependencies(report, signature, CERTIFICATE));
            String subject = cert.at(CERTIFICATE + "/subjectName").asText();
            boolean nested = subject.equals("CN=nested");
            assertEquals(nested, dependsOn(report, signature).contains(ref(stamp)));
            if (signature.equals(tsa)) {
                continue;
            }

            // Pair each file digest with its own CMS signer, regardless of entry order.
            assertEquals(
                    nested ? "Nested Authenticode CMS signature" : "Authenticode CMS signature",
                    signature.at(EVIDENCE).asText());
            var fileDigest =
                    only(
                            dependencies(report, signature, MATERIAL).stream()
                                    .filter(d ->
                                            d.at(MATERIAL + "/format")
                                                    .asText()
                                                    .equals("Authenticode"))
                                    .toList());
            assertEquals(
                    hashes.get(subject), algorithm(components, fileDigest).path("name").asText());
            if (version == Version.VERSION_17) {
                assertEquals(2, targets(signature, "digest").size());
                assertEquals(
                        nested ? Set.of(ref(stamp)) : Set.of(), targets(signature, "timestamp"));
            }
        }
    }

    @Test
    void appliesTheSharedFileSizeLimitToSignedImages() throws Exception {
        // An overlay after the certificate table must not change where the detector reads it.
        var signed =
                signed(false, "SHA-256", signer("limit", "secp256r1", "SHA256withECDSA", false));
        var bytes = image(false, encode(signed, ASN1Encoding.DER));
        int limit = 4 * 1024 * 1024;
        var report =
                directoryAndImage(
                        temp,
                        Version.VERSION_17,
                        Map.of(
                                "at-limit", Arrays.copyOf(bytes, limit),
                                "over-limit", Arrays.copyOf(bytes, limit + 1)));
        assertEquals(List.of("at-limit"), locations(report));
        assertEquals(1, materials(report, "signature").size());
    }

    private static Set<String> targets(JsonNode signature, String role) {
        return signature
                .at(MATERIAL + "/relatedCryptographicAssets")
                .valueStream()
                .filter(link -> role.equals(link.path("type").asText()))
                .map(link -> link.required("ref").asText())
                .collect(Collectors.toSet());
    }
}
