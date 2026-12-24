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

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pkcs.PKCS12PfxPduBuilder;
import org.bouncycastle.pkcs.PKCS12SafeBagBuilder;
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.fixture.Pkcs7Bundles;

class KeyStoreWarningsIT {
    @Test
    void truncatedStoresWarnAtTheirSourceWithoutAddingFindings(@TempDir Path temp)
            throws Exception {
        // Keep the magic and version but omit the entry count in each broken copy.
        Path root = Files.createDirectory(temp.resolve("stores"));
        for (String format : List.of("JKS", "JCEKS")) {
            var store = KeyStore.getInstance(format);
            store.load(null, null);
            var bytes = new ByteArrayOutputStream();
            store.store(bytes, new char[0]);
            byte[] empty = bytes.toByteArray();
            Files.write(root.resolve("empty-" + format), empty);
            Files.write(root.resolve("broken-" + format), Arrays.copyOf(empty, 8));
        }

        // An embedded PKCS#12 store should point to its field in the Kubernetes Secret.
        var bag = new PKCS12SafeBagBuilder(Pkcs7Bundles.certificate("hidden")).build();
        byte[] pfx = new PKCS12PfxPduBuilder().addData(bag).build(null, null).getEncoded();
        String encoded = Base64.getEncoder().encodeToString(Arrays.copyOf(pfx, pfx.length / 2));
        Files.writeString(root.resolve("secret.yaml"), "kind: Secret\ndata:\n  store: " + encoded);

        // Only the truncated stores should warn, and the scan should still succeed.
        Path output = temp.resolve("report.json");
        var diagnostics =
                PackagedCli.run(
                        temp, Map.of(), "scan", "dir", root.toString(), "-o", output.toString());
        assertEquals(3, diagnostics.lines().filter(line -> line.startsWith("[WARN]")).count());
        assertTrue(diagnostics.contains("[WARN] broken-JKS: could not fully read JKS keystore"));
        assertTrue(
                diagnostics.contains("[WARN] broken-JCEKS: could not fully read JCEKS keystore"));
        assertTrue(
                diagnostics.contains("[WARN] secret.yaml:3: could not fully read PKCS12 keystore"));

        // Parse failures must not expose the encoded value or create synthetic components.
        var report = PackagedCli.readReport(output, Version.VERSION_17);
        assertTrue(report.path("components").isEmpty());
        assertFalse(report.toString().contains(encoded));
        assertFalse(diagnostics.contains(encoded));
    }

    @Test
    void encryptedContentsWarnAtTheirSourceAndLeaveReadableCertificatesVisible(@TempDir Path temp)
            throws Exception {
        // Mix readable and encrypted certificate bags in one store.
        Path root = Files.createDirectory(temp.resolve("encrypted"));
        var hidden = Pkcs7Bundles.certificate("hidden");
        var visible = Pkcs7Bundles.certificate("visible");
        var encryptor =
                new JcePKCSPBEOutputEncryptorBuilder(NISTObjectIdentifiers.id_aes256_CBC)
                        .setProvider(new BouncyCastleProvider())
                        .build(UUID.randomUUID().toString().toCharArray());

        var mixed =
                new PKCS12PfxPduBuilder()
                        .addEncryptedData(encryptor, new PKCS12SafeBagBuilder(hidden).build())
                        .addData(new PKCS12SafeBagBuilder(visible).build())
                        .build(null, null);
        Files.write(root.resolve("mixed.p12"), mixed.getEncoded());

        // Even an empty password encrypts the certificates in a JDK PKCS#12 store.
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setCertificateEntry(
                "hidden", new JcaX509CertificateConverter().getCertificate(hidden));
        var bytes = new ByteArrayOutputStream();
        store.store(bytes, new char[0]);
        String encoded = Base64.getEncoder().encodeToString(bytes.toByteArray());
        Files.writeString(root.resolve("secret.yaml"), "kind: Secret\ndata:\n  store: " + encoded);

        // Check the full process output for accidental disclosure, including dependency logs.
        Path output = temp.resolve("report.json");
        var diagnostics =
                PackagedCli.run(
                        temp,
                        Map.of(),
                        "scan",
                        "dir",
                        root.toString(),
                        "--spec-version",
                        "1.6",
                        "-o",
                        output.toString());

        // Only the readable certificate should appear in the report.
        var report = PackagedCli.readReport(output, Version.VERSION_16);
        ScanReports.assertReferences(report);
        assertEquals(List.of("CN=visible"), report.findValuesAsText("subjectName"));
        assertFalse(report.toString().contains("unreadable"));
        assertFalse(report.toString().contains("credential@"));
        assertTrue(
                diagnostics.contains("[WARN] mixed.p12: skipped encrypted PKCS#12"), diagnostics);
        assertTrue(
                diagnostics.contains("[WARN] secret.yaml:3: skipped encrypted PKCS#12"),
                diagnostics);
        assertFalse(diagnostics.contains(encoded));
    }
}
