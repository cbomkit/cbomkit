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

import jakarta.annotation.Nonnull;

import com.fasterxml.jackson.databind.JsonNode;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.cert.X509CertificateHolder;
import org.cyclonedx.Version;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.fixture.TrustedCertificates;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

class OpenSslTrustTest {
    private static final String SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
    private static final String EMAIL = "1.3.6.1.5.5.7.3.4";
    // The purposes p11-kit 0.26 rejects for a blocklisted certificate, as in UBI 9.
    private static final List<String> P11_KIT_DISTRUST = List.of(
            SERVER_AUTH, "1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.3", EMAIL, "1.3.6.1.5.5.7.3.5",
            "1.3.6.1.5.5.7.3.6", "1.3.6.1.5.5.7.3.7", "1.3.6.1.5.5.7.3.8");
    private static final String BUNDLE = "etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt";
    private static final String TLS_BUNDLE = "etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem";
    private static final String ANCHOR = "etc/pki/ca-trust/source/anchors/rejected.pem";

    @Nonnull @TempDir Path temp;

    /** The reproduction from the issue, plus a plain copy that inherits neither setting. */
    @ParameterizedTest
    @EnumSource(value = Version.class, names = {"VERSION_16", "VERSION_17"})
    void opposingSettingsStayWithTheirOccurrencesAfterMerging(Version version) throws Exception {
        var root = Pkcs7Bundles.certificate("Example Root");
        Path files = Files.createDirectory(temp.resolve("scan"));
        Files.writeString(files.resolve("allow.pem"), trusted(root, List.of(SERVER_AUTH), null));
        Files.writeString(files.resolve("reject.pem"), trusted(root, null, List.of(SERVER_AUTH)));
        Files.writeString(files.resolve("plain.pem"), pem(root));

        Path output = temp.resolve("cbom.json");
        CommandResult.run(0, "scan", "dir", files.toString(), "-o", output.toString(),
                "--spec-version", version.getVersionString());
        JsonNode report = PackagedCli.readReport(output, version);
        assertReferences(report);

        var certificates = certificates(report);
        assertEquals(1, certificates.size());
        var certificate = certificates.getFirst();
        assertTrue(certificate.path("properties").isEmpty());
        assertEquals(
                Map.of("allow.pem", "OpenSSL trusted: serverAuth",
                        "reject.pem", "OpenSSL rejected: serverAuth",
                        "plain.pem", ""),
                contexts(certificate));
        for (var occurrence : certificate.at("/evidence/occurrences")) {
            assertEquals(1, occurrence.get("line").asInt());
        }

        // The context describes the block. The file name still supplies the 1.7 extension.
        var properties = certificate.at("/cryptoProperties/certificateProperties");
        assertEquals(version == Version.VERSION_17 ? "pem" : "",
                properties.path("certificateFileExtension").asText());

        // The subject key is the same object in every file and carries no trust decision.
        var key = byReference(report).get(properties.get("subjectPublicKeyRef").asText());
        assertEquals(3, key.at("/evidence/occurrences").size());
        assertFalse(key.toString().contains("OpenSSL"));
    }

    /** A p11-kit openssl-bundle mixes anchors, settings, known and distrusted certificates. */
    @ParameterizedTest
    @EnumSource(value = Version.class, names = {"VERSION_16", "VERSION_17"})
    void mixedBundleKeepsEachEntrysSettingsWithoutMarkingAnchors(Version version) throws Exception {
        var extended = Pkcs7Bundles.certificate("Example extended");
        var neutral = Pkcs7Bundles.certificate("Example neutral");
        var anchor = Pkcs7Bundles.certificate("Example anchor");
        var blocked = Pkcs7Bundles.certificate("Example blocked");
        var unreadable = Pkcs7Bundles.certificate("Example unreadable");
        var extendedTrust = List.of(SERVER_AUTH, "1.2.3.4");
        String bundle = String.join("\n",
                "# Example extended",
                TrustedCertificates.pem(extended, extendedTrust, List.of(EMAIL), "Example extended"),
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

        Path root = Files.createDirectory(temp.resolve("rootfs"));
        for (var file : files.entrySet()) {
            Files.createDirectories(root.resolve(file.getKey()).getParent());
            Files.write(root.resolve(file.getKey()), file.getValue());
        }
        Path layout = temp.resolve("layout");
        OciImages.write(layout, files);
        String spec = version.getVersionString();
        CommandResult.scan("dir", root, temp.resolve("dir.json"),
                "--trust-store", "opt/app/", "--spec-version", spec);
        CommandResult.scan("image", layout, temp.resolve("image.json"),
                "--trust-store", "opt/app", "--spec-version", spec);
        JsonNode directory = PackagedCli.readReport(temp.resolve("dir.json"), version);
        JsonNode image = PackagedCli.readReport(temp.resolve("image.json"), version);
        assertEquals(graph(directory), graph(image));

        var bySubject = new HashMap<String, JsonNode>();
        for (var certificate : certificates(directory)) {
            String subject = certificate.at("/cryptoProperties/certificateProperties/subjectName").asText();
            bySubject.put(subject, certificate);
        }
        assertEquals(5, bySubject.size());
        assertEquals(
                Map.of(BUNDLE, "OpenSSL trusted: serverAuth, 1.2.3.4; rejected: emailProtection",
                        TLS_BUNDLE, ""),
                contexts(bySubject.get("CN=Example extended")));
        assertEquals(Map.of(BUNDLE, "OpenSSL trusted: none", ANCHOR, "OpenSSL rejected: serverAuth"),
                contexts(bySubject.get("CN=Example neutral")));
        assertEquals(Map.of(BUNDLE, "", TLS_BUNDLE, ""), contexts(bySubject.get("CN=Example anchor")));
        assertEquals(
                Map.of(BUNDLE, "OpenSSL rejected: serverAuth, clientAuth, codeSigning, emailProtection, "
                                + "1.3.6.1.5.5.7.3.5, 1.3.6.1.5.5.7.3.6, 1.3.6.1.5.5.7.3.7, timeStamping",
                        "opt/app/blocked.pem", "OpenSSL rejected: serverAuth"),
                contexts(bySubject.get("CN=Example blocked")));
        assertEquals(Map.of(BUNDLE, "OpenSSL trust settings: unreadable"),
                contexts(bySubject.get("CN=Example unreadable")));

        // ca-bundle.trust.crt is not a trust location. The others are, whatever their settings.
        var anchors = List.of("CN=Example extended", "CN=Example neutral", "CN=Example anchor",
                "CN=Example blocked");
        for (var entry : bySubject.entrySet()) {
            String properties = entry.getValue().path("properties").toString();
            assertEquals(anchors.contains(entry.getKey()), properties.contains("cbomkit:trustAnchor"),
                    entry.getKey());
        }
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

    private static List<JsonNode> certificates(JsonNode report) {
        return report.path("components").valueStream()
                .filter(c -> c.at("/cryptoProperties/assetType").asText().equals("certificate"))
                .toList();
    }

    /** The additionalContext of each occurrence by location, empty when absent. */
    private static Map<String, String> contexts(JsonNode certificate) {
        var contexts = new HashMap<String, String>();
        for (var occurrence : certificate.at("/evidence/occurrences")) {
            String previous = contexts.put(
                    occurrence.get("location").asText(), occurrence.path("additionalContext").asText());
            assertNull(previous);
        }
        return contexts;
    }
}
