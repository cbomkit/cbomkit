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
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.cyclonedx.Version;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.fixture.TrustedCertificates;

class OpenSslTrustSettingsTest {
    private static final String SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
    private static final String EMAIL = "1.3.6.1.5.5.7.3.4";
    // The purposes p11-kit 0.26 rejects for a blocklisted certificate, as in UBI 9.
    private static final List<String> P11_KIT_DISTRUST =
            List.of(
                    "1.3.6.1.5.5.7.3.8",
                    SERVER_AUTH,
                    "1.3.6.1.5.5.7.3.2",
                    "1.3.6.1.5.5.7.3.3",
                    EMAIL,
                    "1.3.6.1.5.5.7.3.5",
                    "1.3.6.1.5.5.7.3.6",
                    "1.3.6.1.5.5.7.3.7");
    private static final String BUNDLE = "etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt";
    private static final String TLS_BUNDLE = "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem";
    private static final String ANCHOR = "etc/pki/ca-trust/source/anchors/rejected.pem";
    private static final String ISSUER = "Example extended";

    @Nonnull @TempDir Path temp;

    /**
     * The reproduction from the issue: one component per distinct setting, none for a plain copy.
     */
    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void opposingSettingsGetTheirOwnComponents(Version version) throws Exception {
        // Give the same certificate opposing purposes and an ordinary copy.
        var root = Pkcs7Bundles.certificate("Example Root");
        Path files = Files.createDirectory(temp.resolve("scan"));
        Files.writeString(files.resolve("allow.pem"), trusted(root, List.of(SERVER_AUTH), null));
        Files.writeString(files.resolve("reject.pem"), trusted(root, null, List.of(SERVER_AUTH)));
        Files.writeString(files.resolve("plain.pem"), pem(root));

        // The alias and repeated purposes don't distinguish settings.
        Files.writeString(
                files.resolve("allow-copy.pem"),
                TrustedCertificates.pem(root, List.of(SERVER_AUTH, SERVER_AUTH), null, "copy"));

        // Validate the resulting report against the requested schema.
        Path output = temp.resolve("cbom.json");
        CommandResult.run(
                0,
                "scan",
                "dir",
                files.toString(),
                "-o",
                output.toString(),
                "--spec-version",
                version.getVersionString());
        JsonNode report = PackagedCli.readReport(output, version);
        assertReferences(report);

        // Index the components by location to check which copies were merged.
        String sha256 = sha256(root);
        var byLocations = new HashMap<String, JsonNode>();
        for (var certificate : certificates(report)) {
            byLocations.put(String.join(",", locations(certificate)), certificate);
        }
        assertEquals(
                Set.of("allow-copy.pem,allow.pem", "reject.pem", "plain.pem"),
                byLocations.keySet());

        // Compare the plain fingerprint with the identities of the restricted copies.
        var plain = byLocations.get("plain.pem");
        assertEquals("certificate@id:" + sha256, plain.get("name").asText());
        assertEquals(Map.of("selfSigned", List.of("true")), properties(plain));
        assertEquals(
                Map.of(
                        "selfSigned",
                        List.of("true"),
                        "certificateSha256",
                        List.of(sha256),
                        "opensslTrustedPurposes",
                        List.of(SERVER_AUTH)),
                properties(byLocations.get("allow-copy.pem,allow.pem")));
        assertEquals(
                Map.of(
                        "selfSigned",
                        List.of("true"),
                        "certificateSha256",
                        List.of(sha256),
                        "opensslRejectedPurposes",
                        List.of(SERVER_AUTH)),
                properties(byLocations.get("reject.pem")));

        // Check that the variants retain matching subject and key evidence.
        var names = new ArrayList<String>();
        for (var certificate : byLocations.values()) {
            names.add(certificate.get("name").asText());
            var properties = certificate.at("/cryptoProperties/certificateProperties");
            assertEquals("CN=Example Root", properties.get("subjectName").asText());
            assertEquals(
                    version == Version.VERSION_17 ? "pem" : "",
                    properties.path("certificateFileExtension").asText());

            // Components of one self-signed certificate are not each other's issuers.
            assertTrue(issuers(report, certificate).isEmpty());
            var key = byReference(report).get(properties.get("subjectPublicKeyRef").asText());
            assertEquals(locations(certificate), locations(key));
        }
        assertEquals(3, Set.copyOf(names).size());
    }

    /** A p11-kit openssl-bundle mixes anchors, settings, known and distrusted certificates. */
    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void mixedBundleSplitsCertificatesBySettingsWithoutMarkingAnchors(Version version)
            throws Exception {
        // Build a chain and several unrelated certificates with different trust states.
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair caKey = generator.generateKeyPair();
        var extended = issue(ISSUER, caKey, caKey);
        var leaf = issue("leaf.example", generator.generateKeyPair(), caKey);
        var neutral = Pkcs7Bundles.certificate("Example neutral");
        var anchor = Pkcs7Bundles.certificate("Example anchor");
        var blocked = Pkcs7Bundles.certificate("Example blocked");
        var unreadable = Pkcs7Bundles.certificate("Example unreadable");

        // Place the variants together in an extended OpenSSL bundle.
        String bundle =
                String.join(
                        "\n",
                        "# Example extended",
                        TrustedCertificates.pem(
                                extended, List.of(SERVER_AUTH, "1.2.3.4"), List.of(EMAIL), ISSUER),
                        "# Example neutral",
                        TrustedCertificates.pem(neutral, List.of(), null, "Example neutral"),
                        "# Example anchor",
                        TrustedCertificates.pem(anchor, null, null, "Example anchor"),
                        "# Example blocked",
                        TrustedCertificates.pem(blocked, null, P11_KIT_DISTRUST, "Example blocked"),
                        "# Example unreadable",
                        TrustedCertificates.pem(unreadable, new ASN1Integer(1)));

        // The plain TLS bundle lists the anchors without their settings. A built-in anchor
        // directory and a designated store keep their location rules whatever a block says.
        var files = new LinkedHashMap<String, byte[]>();
        files.put(BUNDLE, ascii(bundle));
        files.put(TLS_BUNDLE, ascii(pem(extended) + pem(anchor)));
        files.put(ANCHOR, ascii(trusted(neutral, null, List.of(SERVER_AUTH))));
        files.put("opt/app/blocked.pem", ascii(trusted(blocked, null, List.of(SERVER_AUTH))));
        files.put("opt/service/leaf.pem", ascii(pem(leaf)));

        // Give the directory and image scans identical files and paths.
        Path root = Files.createDirectory(temp.resolve("rootfs"));
        for (var file : files.entrySet()) {
            Files.createDirectories(root.resolve(file.getKey()).getParent());
            Files.write(root.resolve(file.getKey()), file.getValue());
        }
        Path layout = temp.resolve("layout");
        OciImages.write(layout, files);

        // Apply the same trust selection and schema to both scans.
        String spec = version.getVersionString();
        CommandResult.scan(
                "dir",
                root,
                temp.resolve("dir.json"),
                "--trust-store",
                "opt/app/",
                "--spec-version",
                spec);

        CommandResult.scan(
                "image",
                layout,
                temp.resolve("image.json"),
                "--trust-store",
                "opt/app",
                "--spec-version",
                spec);

        JsonNode report = PackagedCli.readReport(temp.resolve("dir.json"), version);
        JsonNode image = PackagedCli.readReport(temp.resolve("image.json"), version);
        assertEquals(graph(report), graph(image));

        // Compare the distinct trust settings against their original locations.
        var byLocation = new TreeMap<String, JsonNode>();
        for (var certificate : certificates(report)) {
            String subject =
                    certificate.at("/cryptoProperties/certificateProperties/subjectName").asText();
            assertNull(
                    byLocation.put(
                            subject + " @ " + String.join(",", locations(certificate)),
                            certificate));
        }
        assertEquals(
                Set.of(
                        "CN=Example extended @ " + BUNDLE,
                        "CN=Example extended @ " + TLS_BUNDLE,
                        "CN=Example neutral @ " + BUNDLE,
                        "CN=Example neutral @ " + ANCHOR,
                        // Without trusted or rejected lists, the p11-kit anchor merges with its
                        // plain copy.
                        "CN=Example anchor @ " + BUNDLE + "," + TLS_BUNDLE,
                        "CN=Example blocked @ " + BUNDLE,
                        "CN=Example blocked @ opt/app/blocked.pem",
                        "CN=Example unreadable @ " + BUNDLE,
                        "CN=leaf.example @ opt/service/leaf.pem"),
                byLocation.keySet());

        // Purposes are listed in OID order. An empty list is written as none.
        assertEquals(
                Map.of(
                        "selfSigned",
                        List.of("true"),
                        "certificateSha256",
                        List.of(sha256(extended)),
                        "opensslTrustedPurposes",
                        List.of("1.2.3.4", SERVER_AUTH),
                        "opensslRejectedPurposes",
                        List.of(EMAIL)),
                properties(byLocation.get("CN=Example extended @ " + BUNDLE)));
        assertEquals(
                Map.of(
                        "selfSigned",
                        List.of("true"),
                        "certificateSha256",
                        List.of(sha256(neutral)),
                        "opensslTrustedPurposes",
                        List.of("none")),
                properties(byLocation.get("CN=Example neutral @ " + BUNDLE)));
        assertEquals(
                Map.of(
                        "selfSigned",
                        List.of("true"),
                        "certificateSha256",
                        List.of(sha256(blocked)),
                        "opensslRejectedPurposes",
                        P11_KIT_DISTRUST.stream().sorted().toList()),
                properties(byLocation.get("CN=Example blocked @ " + BUNDLE)));
        assertEquals(
                Map.of(
                        "selfSigned",
                        List.of("true"),
                        "certificateSha256",
                        List.of(sha256(unreadable)),
                        "opensslTrustSettings",
                        List.of("unreadable")),
                properties(byLocation.get("CN=Example unreadable @ " + BUNDLE)));

        // ca-bundle.trust.crt is not a trust location. The others are, whatever their settings.
        var anchors =
                Set.of(
                        "CN=Example extended @ " + TLS_BUNDLE,
                        "CN=Example neutral @ " + ANCHOR,
                        "CN=Example anchor @ " + BUNDLE + "," + TLS_BUNDLE,
                        "CN=Example blocked @ opt/app/blocked.pem");
        for (var entry : byLocation.entrySet()) {
            boolean anchored = properties(entry.getValue()).containsKey("trustAnchor");
            assertEquals(anchors.contains(entry.getKey()), anchored, entry.getKey());
        }

        // The leaf links to the issuer's components with and without settings.
        assertEquals(
                Set.of(
                        byLocation.get("CN=Example extended @ " + BUNDLE).get("bom-ref").asText(),
                        byLocation
                                .get("CN=Example extended @ " + TLS_BUNDLE)
                                .get("bom-ref")
                                .asText()),
                Set.copyOf(
                        issuers(report, byLocation.get("CN=leaf.example @ opt/service/leaf.pem"))));
    }

    private static X509CertificateHolder issue(String subject, KeyPair key, KeyPair signer)
            throws Exception {
        return new JcaX509v3CertificateBuilder(
                        new X500Name("CN=" + ISSUER),
                        BigInteger.ONE,
                        new Date(0),
                        new Date(86_400_000L),
                        new X500Name("CN=" + subject),
                        key.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withECDSA").build(signer.getPrivate()));
    }

    private static String trusted(
            X509CertificateHolder certificate, List<String> trusted, List<String> rejected)
            throws Exception {
        return TrustedCertificates.pem(certificate, trusted, rejected, null);
    }

    private static String pem(X509CertificateHolder certificate) throws Exception {
        return Pkcs7Bundles.pem("CERTIFICATE", certificate.getEncoded());
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    private static String sha256(X509CertificateHolder certificate) throws Exception {
        return HexFormat.of()
                .formatHex(MessageDigest.getInstance("SHA-256").digest(certificate.getEncoded()));
    }

    private static List<JsonNode> certificates(JsonNode report) {
        return report.path("components")
                .valueStream()
                .filter(c -> c.at("/cryptoProperties/assetType").asText().equals("certificate"))
                .toList();
    }

    private static List<String> locations(JsonNode component) {
        return component
                .at("/evidence/occurrences")
                .valueStream()
                .map(o -> o.get("location").asText())
                .sorted()
                .toList();
    }

    /** The cbomkit properties of a component by name without the namespace, in report order. */
    private static Map<String, List<String>> properties(JsonNode component) {
        var properties = new HashMap<String, List<String>>();
        for (var property : component.path("properties")) {
            String name = property.get("name").asText().replaceFirst("^cbomkit:", "");
            properties
                    .computeIfAbsent(name, ignored -> new ArrayList<>())
                    .add(property.get("value").asText());
        }

        return properties;
    }

    private static List<String> issuers(JsonNode report, JsonNode certificate) {
        var components = byReference(report);
        return dependsOn(report, certificate).stream()
                .filter(ref ->
                        components
                                .get(ref)
                                .at("/cryptoProperties/assetType")
                                .asText()
                                .equals("certificate"))
                .toList();
    }
}
