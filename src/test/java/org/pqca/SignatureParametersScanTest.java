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
import java.math.BigInteger;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.cms.SignerInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.pqca.fixture.JsonWebKeys;

/** Digests and signature parameters must survive from the encoded identifier to the report. */
class SignatureParametersScanTest {
    private static final String CERTIFICATE = "/cryptoProperties/certificateProperties";
    private static final String PSS_OID = "1.2.840.113549.1.1.10";
    @Nonnull @TempDir Path temp;

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void pssSignaturesWithTheSameKeyStayDistinctByHash(Version version) throws Exception {
        // Sign two certificates with one key, so only the declared parameters differ.
        var key = JsonWebKeys.pair("RSA");
        var sha256 = certificate(key, "sha256", "SHA256withRSAandMGF1");
        var sha512 = certificate(key, "sha512", "SHA512withRSAandMGF1");

        // Reuse those identifiers in two CMS signers over the same SHA-384 content digest.
        var signer = new Signer(key, sha256, "SHA384withRSA", false);
        var signed = sign(false, List.of(), signer);
        var original = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var files = new HashMap<String, byte[]>();
        for (var entry : Map.of("sha256", sha256, "sha512", sha512).entrySet()) {
            var scheme = entry.getValue().getSignatureAlgorithm();
            files.put(entry.getKey() + ".cer", entry.getValue().getEncoded());
            files.put(
                    entry.getKey() + ".p7s",
                    replaceSigners(
                            signed,
                            withAlgorithms(original, original.getDigestAlgorithm(), scheme)));
        }
        var report = directoryAndImage(temp, version, files);
        assertValid(report, version);
        var components = byReference(report);

        // Each certificate and CMS signature refers to the variant it declares.
        var names =
                Map.of(
                        "sha256", "RSA-PSS-SHA-256-MGF1-256-2048",
                        "sha512", "RSA-PSS-SHA-512-MGF1-512-2048");
        for (var entry : names.entrySet()) {
            var certificate = at(components, CERTIFICATE, entry.getKey() + ".cer");
            var issuer =
                    components.get(certificate.at(CERTIFICATE + "/signatureAlgorithmRef").asText());
            var signature = signature(report, entry.getKey() + ".p7s");
            var hash = entry.getKey().equals("sha256") ? "SHA-256" : "SHA-512";
            assertEquals(entry.getValue(), issuer.path("name").asText());
            assertEquals(PSS_OID, issuer.at("/cryptoProperties/oid").asText());
            assertTrue(dependencyNames(report, issuer).contains(hash));
            assertEquals(ref(issuer), ref(algorithm(components, signature)));

            // The content digest is a separate declaration.
            var digest = linkedMaterial(report, signature, "digest");
            assertEquals("SHA-384", algorithm(components, digest).path("name").asText());
            assertFalse(dependencyNames(report, issuer).contains("SHA-384"));
        }
        assertEquals(
                Set.copyOf(names.values()),
                Set.copyOf(
                        components.values().stream()
                                .map(c -> c.path("name").asText())
                                .filter(name -> name.startsWith("RSA-PSS"))
                                .toList()));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void cmsDigestsStaySeparateFromTheSignatureAndTheCertificate(Version version) throws Exception {
        // Change only the content digest between files. RIPEMD-160 belongs to the signature.
        var signer = signer("signer", "RSA", "SHA256withRSA", false);
        var signed = sign(false, List.of(signer.certificate()), signer);
        var original = SignerInfo.getInstance(signed.getSignerInfos().getObjectAt(0));
        var digests =
                Map.of(
                        "sha512-256", List.of("2.16.840.1.101.3.4.2.6", "SHA-512/256"),
                        "shake256", List.of("2.16.840.1.101.3.4.2.12", "SHAKE256"),
                        "sm3", List.of("1.2.156.10197.1.401", "SM3"),
                        "unknown", List.of("1.2.3.4", "1.2.3.4"));
        var files = new HashMap<String, byte[]>();
        for (var entry : digests.entrySet()) {
            var edited =
                    withAlgorithms(original, id(entry.getValue().getFirst()), id("1.3.36.3.3.1.2"));
            files.put(entry.getKey() + ".p7s", replaceSigners(signed, edited));
        }
        var report = directoryAndImage(temp, version, files);
        assertValid(report, version);
        var components = byReference(report);

        for (var entry : digests.entrySet()) {
            // The digest keeps its encoded OID, its name and the file that declares it.
            var signature = signature(report, entry.getKey() + ".p7s");
            var digest = linkedMaterial(report, signature, "digest");
            var hash = algorithm(components, digest);
            assertEquals(entry.getKey() + ".p7s", location(digest));
            assertEquals(entry.getValue().getLast(), hash.path("name").asText());
            assertEquals(entry.getValue().getFirst(), hash.at("/cryptoProperties/oid").asText());

            // The signature keeps its own hash and signer, whatever the content digest is.
            var scheme = algorithm(components, signature);
            assertEquals("RSA-PKCS1-1.5-RIPEMD-160-2048", scheme.path("name").asText());
            assertEquals("1.3.36.3.3.1.2", scheme.at("/cryptoProperties/oid").asText());
            var certificate = only(dependencies(report, signature, CERTIFICATE));
            var issuer =
                    components.get(certificate.at(CERTIFICATE + "/signatureAlgorithmRef").asText());
            assertEquals("RSA-PKCS1-1.5-SHA-256-2048", issuer.path("name").asText());
        }
    }

    private static X509CertificateHolder certificate(KeyPair key, String name, String scheme)
            throws Exception {
        var subject = new X500Name("CN=" + name);
        return new JcaX509v3CertificateBuilder(
                        subject,
                        BigInteger.ONE,
                        new Date(0),
                        new Date(86_400_000L),
                        subject,
                        key.getPublic())
                .build(
                        new JcaContentSignerBuilder(scheme)
                                .setProvider(new BouncyCastleProvider())
                                .build(key.getPrivate()));
    }

    private static AlgorithmIdentifier id(String oid) {
        return new AlgorithmIdentifier(new ASN1ObjectIdentifier(oid));
    }

    private static JsonNode at(Map<String, JsonNode> components, String path, String file) {
        return only(
                components.values().stream()
                        .filter(c -> c.at(path).isObject() && file.equals(location(c)))
                        .toList());
    }

    private static JsonNode signature(JsonNode report, String file) {
        return only(
                materials(report, "signature").stream()
                        .filter(s -> file.equals(location(s)))
                        .toList());
    }

    private static Set<String> dependencyNames(JsonNode report, JsonNode component) {
        var components = byReference(report);
        return Set.copyOf(
                dependsOn(report, component).stream()
                        .map(ref -> components.get(ref).path("name").asText())
                        .toList());
    }

    private static void assertValid(JsonNode report, Version version) throws Exception {
        var errors = new JsonParser().validate(report.toString(), version);
        assertTrue(errors.isEmpty(), errors::toString);
    }
}
