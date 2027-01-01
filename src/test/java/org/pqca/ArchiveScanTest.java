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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.fixture.Pkcs7Bundles;

class ArchiveScanTest {
    @TempDir Path temp;

    private static byte[] certificate() throws Exception {
        var der = Pkcs7Bundles.certificate("Bundled CA").getEncoded();
        return Pkcs7Bundles.pem("CERTIFICATE", der).getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] trustStore(byte[] pem) throws Exception {
        var certificate =
                (X509Certificate)
                        CertificateFactory.getInstance("X.509")
                                .generateCertificate(new java.io.ByteArrayInputStream(pem));
        var store = KeyStore.getInstance("JKS");
        store.load(null, null);
        store.setCertificateEntry("ca", certificate);
        var bytes = new ByteArrayOutputStream();
        store.store(bytes, "changeit".toCharArray());
        return bytes.toByteArray();
    }

    /** A ZIP archive of alternating entry names and contents. */
    private static byte[] zip(Object... entries) throws IOException {
        var bytes = new ByteArrayOutputStream();
        try (var zip = new ZipOutputStream(bytes)) {
            for (int i = 0; i < entries.length; i += 2) {
                zip.putNextEntry(new ZipEntry((String) entries[i]));
                zip.write((byte[]) entries[i + 1]);
                zip.closeEntry();
            }
        }
        return bytes.toByteArray();
    }

    @Test
    void reportsTheCertificateAndKeyStoreInsideAJar() throws Exception {
        var pem = certificate();
        var jar =
                zip(
                        "BOOT-INF/classes/ca.pem",
                        pem,
                        "BOOT-INF/classes/truststore.jks",
                        trustStore(pem));
        var report = directoryAndImage(temp, Version.VERSION_17, Map.of("app.jar", jar));
        assertEquals(
                List.of(
                        "app.jar!/BOOT-INF/classes/ca.pem",
                        "app.jar!/BOOT-INF/classes/truststore.jks"),
                locations(report));
        assertEquals(
                1,
                report.path("components")
                        .valueStream()
                        .filter(c ->
                                c.at("/cryptoProperties/assetType").asText().equals("certificate"))
                        .count());
    }

    @Test
    void followsNestedArchivesByContentAndAboveTheFileSizeLimit() throws Exception {
        // Random padding keeps the outer archive over 4 MiB after compression.
        var padding = new byte[5 << 20];
        new Random(1).nextBytes(padding);
        var jar = zip("ca.pem", certificate());
        var war = zip("assets/blob.bin", padding, "WEB-INF/lib/client.jar", jar);
        var report = directoryAndImage(temp, Version.VERSION_17, Map.of("opt/app.data", war));
        assertEquals(List.of("opt/app.data!/WEB-INF/lib/client.jar!/ca.pem"), locations(report));
    }

    @Test
    void archivePathsDoNotDeclareSystemTrust() throws Exception {
        var report =
                directoryAndImage(
                        temp,
                        Version.VERSION_17,
                        Map.of(
                                "usr/local/share/ca-certificates/bundle.zip",
                                zip("ca.crt", certificate())));
        assertFalse(report.toString().contains("trustAnchor"), report::toString);
    }

    @Test
    void ignorePatternsTreatArchivesAsDirectories() throws Exception {
        Path root = Files.createDirectory(temp.resolve("root"));
        var pem = certificate();
        Files.write(root.resolve("app.war"), zip("WEB-INF/ca.pem", pem, "other/ca.pem", pem));
        Files.writeString(root.resolve(".cbomkitignore"), "app.war/WEB-INF/\n");
        var report = CommandResult.scan("dir", root, temp.resolve("a.json"));
        assertEquals(List.of("app.war!/other/ca.pem"), locations(report));

        // A scan that examines no files fails, so keep one file outside the archive.
        Files.writeString(root.resolve("notes.txt"), "no findings");
        report = CommandResult.scan("dir", root, temp.resolve("b.json"), "--ignore", "*.war");
        assertEquals(List.of(), locations(report));
    }

    @Test
    void skipsHostileAndCorruptInputWithAReasonAndContinues() throws Exception {
        var pem = certificate();
        Path root = Files.createDirectory(temp.resolve("root"));
        Files.write(root.resolve("bomb.zip"), zip("zeros", new byte[8 << 20]));

        byte[] nested = zip("ca.pem", pem);
        for (int level = 0; level < 5; level++) {
            nested = zip("next.zip", nested);
        }
        Files.write(root.resolve("deep.zip"), nested);
        Files.write(root.resolve("names.zip"), zip("../up.pem", pem, "/absolute.pem", pem));
        Files.write(root.resolve("corrupt.zip"), new byte[] {'P', 'K', 3, 4, 1, 2, 3});

        var links = new ByteArrayOutputStream();
        try (var zip = new ZipArchiveOutputStream(links)) {
            var link = new ZipArchiveEntry("link.pem");
            link.setUnixMode(0120777);
            zip.putArchiveEntry(link);
            zip.write("/etc/passwd".getBytes(StandardCharsets.US_ASCII));
            zip.closeArchiveEntry();
        }
        Files.write(root.resolve("links.zip"), links.toByteArray());
        Files.write(root.resolve("plain.pem"), pem);

        Path output = temp.resolve("report.json");
        var result = CommandResult.run(0, "scan", "dir", root.toString(), "-o", output.toString());
        assertEquals(List.of("plain.pem"), locations(JSON.readTree(output.toFile())));
        for (String message :
                List.of(
                        "bomb.zip!/zeros: compression ratio over 100",
                        "nested more than 5 deep",
                        "names.zip!/../up.pem: unsafe entry name",
                        "names.zip!//absolute.pem: unsafe entry name",
                        "corrupt.zip: corrupt or unsupported archive",
                        "links.zip!/link.pem: symbolic link")) {
            assertTrue(result.err().contains(message), () -> message + "\n" + result.err());
        }
    }

    @Test
    void reportsOversizedEntries() throws Exception {
        var entries = new LinkedHashMap<String, byte[]>();
        var large = new byte[5 << 20];
        new Random(2).nextBytes(large);
        entries.put("large.bin", large);
        Path root = Files.createDirectory(temp.resolve("root"));
        Files.write(root.resolve("app.zip"), zip("large.bin", large, "ca.pem", certificate()));
        Path output = temp.resolve("report.json");
        var result = CommandResult.run(0, "scan", "dir", root.toString(), "-o", output.toString());
        assertEquals(List.of("app.zip!/ca.pem"), locations(JSON.readTree(output.toFile())));
        assertTrue(result.err().contains("app.zip: 1 entry over the file size limit"), result::err);
    }

    private CommandResult scan(Path root, Path output, String... options) {
        var args = new java.util.ArrayList<>(List.of("scan", "dir", root.toString()));
        args.addAll(List.of("-o", output.toString()));
        args.addAll(List.of(options));
        return CommandResult.run(0, args.toArray(String[]::new));
    }

    @Test
    void skipsXzEntriesWithoutTheDecoder() throws Exception {
        var bytes = new ByteArrayOutputStream();
        try (var zip = new ZipArchiveOutputStream(bytes)) {
            var entry = new ZipArchiveEntry("packed.pem");
            entry.setMethod(95);
            entry.setSize(4);
            entry.setCompressedSize(4);
            entry.setCrc(0);
            zip.addRawArchiveEntry(entry, new java.io.ByteArrayInputStream(new byte[4]));
            zip.putArchiveEntry(new ZipArchiveEntry("ca.pem"));
            zip.write(certificate());
            zip.closeArchiveEntry();
        }
        Path root = Files.createDirectory(temp.resolve("root"));
        Files.write(root.resolve("app.zip"), bytes.toByteArray());
        Path output = temp.resolve("report.json");

        var result = scan(root, output);

        assertEquals(List.of("app.zip!/ca.pem"), locations(JSON.readTree(output.toFile())));
        assertTrue(
                result.err().contains("app.zip!/packed.pem: encrypted or unsupported compression"),
                result::err);
    }

    @Test
    void reportsNoFindingsFromAnEntryThatFailsItsChecksum() throws Exception {
        var pem = certificate();
        var text = "comment A\n".getBytes(StandardCharsets.US_ASCII);
        var damaged = java.util.Arrays.copyOf(text, text.length + pem.length);
        System.arraycopy(pem, 0, damaged, text.length, pem.length);
        var bytes = new ByteArrayOutputStream();
        try (var zip = new ZipArchiveOutputStream(bytes)) {
            var entry = new ZipArchiveEntry("damaged.pem");
            entry.setMethod(ZipEntry.STORED);
            entry.setSize(damaged.length);
            var crc = new java.util.zip.CRC32();
            crc.update(damaged);
            entry.setCrc(crc.getValue());
            zip.putArchiveEntry(entry);
            zip.write(damaged);
            zip.closeArchiveEntry();
            zip.putArchiveEntry(new ZipArchiveEntry("good.pem"));
            zip.write(pem);
            zip.closeArchiveEntry();
        }
        var archive = bytes.toByteArray();
        var marker = "comment A".getBytes(StandardCharsets.US_ASCII);
        int at = 0;
        while (!java.util.Arrays.equals(
                archive, at, at + marker.length, marker, 0, marker.length)) {
            at++;
        }
        archive[at + marker.length - 1] = 'B';
        Path root = Files.createDirectory(temp.resolve("root"));
        Files.write(root.resolve("app.zip"), archive);
        Files.write(root.resolve("outer.zip"), zip("app.zip", archive));
        Path output = temp.resolve("report.json");

        var result = scan(root, output);

        assertEquals(
                List.of("app.zip!/good.pem", "outer.zip!/app.zip!/good.pem"),
                locations(JSON.readTree(output.toFile())));
        assertTrue(result.err().contains("app.zip!/damaged.pem: corrupt entry"), result::err);
    }

    @Test
    void ignorePatternsSeeThroughRedundantPathSegments() throws Exception {
        Path root = Files.createDirectory(temp.resolve("root"));
        var pem = certificate();
        Files.write(root.resolve("app.war"), zip("./WEB-INF/ca.pem", pem, "WEB-INF//b.pem", pem));
        var report =
                CommandResult.scan(
                        "dir", root, temp.resolve("a.json"), "--ignore", "app.war/WEB-INF/");
        assertEquals(List.of(), locations(report));
    }

    @Test
    void literalExclamationDirectoriesAreNotArchives() throws Exception {
        var pem = certificate();
        var report =
                directoryAndImage(
                        temp,
                        Version.VERSION_17,
                        Map.of(
                                "app.jar",
                                zip("ca.pem", pem),
                                "app.jar!/ca.pem",
                                pem,
                                "usr/local/share/ca-certificates/release!/ca.crt",
                                pem));
        assertEquals(
                List.of(
                        "app.jar!/ca.pem",
                        "app.jar%21/ca.pem",
                        "usr/local/share/ca-certificates/release%21/ca.crt"),
                locations(report));
        assertTrue(report.toString().contains("trustAnchor"), report::toString);
    }

    @Test
    void configurationCannotDeclareTrustForAnArchiveEntry() throws Exception {
        var report =
                directoryAndImage(
                        temp,
                        Version.VERSION_17,
                        Map.of(
                                "etc/ca-certificates.conf",
                                "release.zip!/ca.crt\n".getBytes(StandardCharsets.US_ASCII),
                                "usr/share/ca-certificates/release.zip",
                                zip("ca.crt", certificate())));
        assertFalse(report.toString().contains("trustAnchor"), report::toString);
    }

    @Test
    void reportsADamagedDirectory() throws Exception {
        Path root = Files.createDirectory(temp.resolve("root"));
        var archive = zip("ca.pem", certificate());
        // Break the signature of the only central directory record.
        int record = archive.length - 4;
        while (archive[record] != 'P' || archive[record + 2] != 1) {
            record--;
        }
        archive[record + 2] = 9;
        Files.write(root.resolve("damaged.zip"), archive);
        var result = scan(root, temp.resolve("report.json"));
        assertTrue(result.err().contains("damaged.zip: corrupt or unsupported"), result::err);
    }

    @Test
    void keepsControlCharactersOutOfWarnings() throws Exception {
        Path root = Files.createDirectory(temp.resolve("root"));
        Files.write(root.resolve("app.zip"), zip("../a\nb.pem", certificate()));
        var result = scan(root, temp.resolve("report.json"));
        assertTrue(
                result.err().contains("app.zip!/../a\\u{000A}b.pem: unsafe entry name"),
                result::err);
    }
}
