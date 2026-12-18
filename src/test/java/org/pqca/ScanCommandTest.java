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
import static org.pqca.CommandResult.run;
import static org.pqca.CommandResult.scan;
import static org.pqca.ScanReports.JSON;
import static org.pqca.ScanReports.locations;

import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.pqca.command.ScanCommand;
import org.pqca.fixture.Pkcs7Bundles;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

class ScanCommandTest {
    private static final Path FILES = Path.of("src/test/resources/fixtures");
    @TempDir Path temp;

    @Test
    void helpListsOnlyTheOptionsEachScannerAccepts() {
        var root = run(0, "--help");
        assertTrue(root.out().startsWith("Usage: cbomkit"));
        assertTrue(root.err().isEmpty(), root::err);
        assertTrue(run(0, "scan", "-h").out().startsWith("Usage: cbomkit scan"));
        for (String scanner : List.of("code", "dir", "image")) {
            String help = run(0, "scan", scanner, "--help").out();
            assertTrue(help.startsWith("Usage: cbomkit scan " + scanner), help);
            assertTrue(help.contains("--spec-version") && help.contains("default: 1.7"), help);
            assertEquals(scanner.equals("dir"), help.contains("--phase"));
            assertEquals(scanner.equals("code"), help.contains("--language"));
            if (scanner.equals("code")) {
                assertTrue(help.contains("Select a language: " + String.join(", ", Checkout.bundledLanguages())), help);
            }
            for (String option : List.of("--confidence", "--ccadb", "--trust-store")) {
                assertEquals(!scanner.equals("code"), help.contains(option), help);
            }
        }
    }

    @Test
    void parentHelpPreservesTheScannerErrorWriter() throws Exception {
        Files.writeString(temp.resolve("input.txt"), "sample");
        var cli = Main.commandLine().setOut(new PrintWriter(Writer.nullWriter()));
        var dir = cli.getSubcommands().get("scan").getSubcommands().get("dir");
        var err = new StringWriter();
        dir.setErr(new PrintWriter(err));

        assertEquals(0, cli.execute("--help"));
        assertEquals(0, cli.execute("scan", "--help"));
        Path output = temp.resolve("report.json");
        assertEquals(0, cli.execute("scan", "dir", temp.toString(), "-o", output.toString()));
        assertEquals(
                List.of("Scan coverage: examined=1, ignored=0, skipped=0", "[INFO] Wrote CBOM to " + output),
                err.toString().lines().toList());
    }

    @Test
    void progressWarningsAndCompletionUseTheCommandErrorWriter() throws Exception {
        Path root = Files.createDirectory(temp.resolve("files"));
        Path file = root.resolve("store.p12");
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        var certificate = new JcaX509CertificateConverter().getCertificate(Pkcs7Bundles.certificate("root"));
        store.setCertificateEntry("root", certificate);
        try (var stream = Files.newOutputStream(file)) {
            store.store(stream, new char[0]);
        }
        Path image = temp.resolve("layout");
        OciImages.write(image, Map.of("store.p12", Files.readAllBytes(file)));

        Path output = temp.resolve("report.json");
        String warning = "[WARN] store.p12: skipped encrypted PKCS#12 contents. "
                + "Some certificates may be missing.";
        String coverage = "Scan coverage: examined=1, ignored=0, skipped=0";
        String completion = "[INFO] Wrote CBOM to " + output;
        var directory = run(0, "scan", "dir", root.toString(), "-o", output.toString());
        assertTrue(directory.out().isEmpty());
        assertEquals(List.of(warning, coverage, completion), directory.err().lines().toList());

        var err = new StringWriter();
        var standalone = ScanCommand.create().setErr(new PrintWriter(err));
        assertEquals(0, standalone.execute("dir", root.toString(), "-o", output.toString()));
        assertEquals(List.of(warning, coverage, completion), err.toString().lines().toList());

        var result = run(0, "scan", "image", image.toString(), "-o", output.toString());
        assertTrue(result.out().isEmpty());
        assertEquals(
                List.of(
                        "[INFO] Reading 1 image layer...",
                        "[INFO] Scanning files in the final image filesystem...",
                        warning,
                        coverage,
                        completion),
                result.err().lines().toList());
    }

    @ParameterizedTest
    @MethodSource("org.pqca.Checkout#bundledLanguages")
    void oneLanguageLimitsTheScanToItsSources(String language) throws Exception {
        var report = scan("code", Checkout.ROOT, temp.resolve("code.json"), "--language", language);
        Checkout.assertFindings(report, List.of(language));
    }

    @Test
    void repeatedLanguagesDoNotDuplicateOccurrencesInVersion16() throws Exception {
        var selected = Checkout.bundledLanguages().stream().limit(2).toList();
        var report = scan("code", Checkout.ROOT, temp.resolve("code.json"), "--spec-version", "1.6",
                "--language", selected.getFirst(), "--language", selected.getLast(),
                "--language", selected.getFirst());
        Checkout.assertFindings(report, selected);
        assertEquals("1.6", report.get("specVersion").asText());
        assertTrue(report.findValues("algorithmFamily").isEmpty());
    }

    @Test
    void invalidLanguageSelectionsPreserveThePreviousReport() throws Exception {
        Path output = Files.writeString(temp.resolve("report.json"), "previous");
        var bundled = Checkout.bundledLanguages();
        var invalidNames = new ArrayList<>(List.of("java", "python", "csharp", "go", "cpp", "ruby", ""));
        invalidNames.removeAll(bundled);
        for (String invalid : invalidNames) {
            var result = run(2, "scan", "code", Checkout.ROOT.toString(), "--language", bundled.getFirst(),
                    "--language", invalid, "-o", output.toString());
            assertTrue(result.err().contains("Bundled languages: " + String.join(", ", bundled)), result::err);
            assertEquals("previous", Files.readString(output));
        }
    }

    @Test
    void unsupportedOptionsAndInvalidValuesAreUsageErrors() throws Exception {
        Path output = Files.writeString(temp.resolve("report.json"), "previous");
        assertUsageError(output, "dir", "--language", "java", "--language");
        assertUsageError(output, "image", "--language", "java", "--language");
        assertUsageError(output, "code", "--phase", "build", "--phase");
        assertUsageError(output, "image", "--phase", "build", "--phase");
        assertUsageError(output, "dir", "--phase", "unknown", "Unknown CycloneDX lifecycle phase 'unknown'");
        assertUsageError(output, "dir", "--spec-version", "1.5", "1.6 or 1.7");
        assertUsageError(output, "dir", "--confidence", "certain", "low, medium or high");
        assertUsageError(output, "dir", "--trust-store", "../roots", "--trust-store");
        assertUsageError(output, "dir", "--ignore", "[a", "Invalid ignore pattern '[a' in --ignore");
        run(2, "scan", "dir", temp.toString());
        run(2, "scan", "dir", "-o", output.toString());
        run(2, "scan", "bad-command");
        assertEquals("previous", Files.readString(output));
    }

    private void assertUsageError(Path output, String scanner, String option, String value, String message) {
        var result = run(2, "scan", scanner, temp.toString(), option, value, "-o", output.toString());
        assertTrue(result.out().isEmpty());
        assertTrue(result.err().contains(message), result::err);
    }

    @Test
    void directoryPhaseAndFieldsFollowTheRequestedSchema() throws Exception {
        var built = scan("dir", FILES, temp.resolve("built.json"), "--phase", "post-build");
        assertEquals("post-build", built.at("/metadata/lifecycles/0/phase").asText());
        Path output = temp.resolve("deployed.json");
        run(0, "scan", "dir", "--phase", "operations", "--spec-version", "1.6",
                "--output", output.toString(), FILES.toString());
        var deployed = JSON.readTree(output.toFile());
        assertEquals("1.6", deployed.path("specVersion").asText());
        assertEquals("operations", deployed.at("/metadata/lifecycles/0/phase").asText());
        assertEquals(locations(built), locations(deployed));
        assertTrue(deployed.findValuesAsText("curve").contains("secp256r1"));
        assertFalse(deployed.findValues("algorithmRef").isEmpty());
        for (String field : List.of("algorithmFamily", "ellipticCurve", "relatedCryptographicAssets")) {
            assertTrue(deployed.findValues(field).isEmpty(), field);
        }
    }

    @Test
    void confidenceDefaultsToMediumAndFiltersBeforeOverlappingMatches() throws Exception {
        Path root = Files.createDirectory(temp.resolve("app"));
        String value = "q7Xk2Lm9Rt" + "4Vb8Nz3Wc6";
        Files.writeString(root.resolve("app.conf"), "my_token.auth_password = \"" + value + "\"\n");
        Path output = temp.resolve("report.json");
        var defaults = scan("dir", root, output);
        assertFalse(defaults.toString().contains(value));
        assertEquals(List.of("credential@generic-api-key"), defaults.path("components").findValuesAsText("name"));
        var low = scan("dir", root, output, "--confidence", "low");
        assertEquals(List.of("credential@generic-password"), low.path("components").findValuesAsText("name"));
        assertTrue(scan("dir", root, output, "--confidence", "high").path("components").isEmpty());
    }

    @Test
    void ignoredSourcesNeverReachTheAnalyzers() throws Exception {
        var checkout = Checkout.copy(temp.resolve("checkout"));
        Files.writeString(checkout.resolve(".cbomkitignore"), "python/\ngo/\n");
        var code = scan("code", checkout, temp.resolve("code.json"),
                "--ignore", "second/", "--ignore", "dotnet/", "--ignore", "cpp/include/", "--ignore", "*.cpp");
        var expected = new ArrayList<String>();
        if (Checkout.bundledLanguages().contains("cpp")) {
            expected.add("cpp/hash.c");
        }
        if (Checkout.bundledLanguages().contains("java")) {
            expected.add("first/src/Hash.java");
        }
        assertEquals(expected, locations(code));
    }

    @Test
    void directoryScanCombinesIgnoreOptionsAndSkipsTheIgnoreFileItself() throws Exception {
        Path root = Files.createDirectory(temp.resolve("files"));
        String pem = Files.readString(FILES.resolve("ec-certificate.pem"));
        Files.writeString(root.resolve(".cbomkitignore"), "ignored.pem\n" + pem);
        for (String file : List.of("ignored.pem", "local.key", "kept.pem")) {
            Files.writeString(root.resolve(file), pem);
        }
        assertEquals(List.of("kept.pem"), locations(scan("dir", root, temp.resolve("dir.json"), "--ignore", "*.key")));
    }

    @Test
    void emptyScansExcludeTheOutputAndFailuresPreserveIt() throws Exception {
        Path root = Files.createDirectory(temp.resolve("empty"));
        Path output = root.resolve("report.json");
        assertTrue(scan("code", root, output).path("components").isEmpty());
        Files.writeString(output, Files.readString(FILES.resolve("ec-certificate.pem")));
        String before = Files.readString(output);
        var empty = run(1, "scan", "dir", root.toString(), "-o", output.toString());
        assertTrue(empty.err().contains("No eligible files examined"), empty::err);
        assertEquals(before, Files.readString(output));

        Files.writeString(root.resolve(".cbomkitignore"), "ok/\nsrc/{a,b\n");
        var result = run(2, "scan", "dir", root.toString(), "-o", output.toString());
        assertTrue(result.err().contains("in .cbomkitignore"), result::err);
        var failure = run(1, "scan", "dir", temp.resolve("missing").toString(), "-o", output.toString());
        assertTrue(failure.out().isEmpty());
        assertTrue(failure.err().startsWith("[ERROR] "), failure::err);
        assertFalse(failure.err().contains("Wrote CBOM"), failure::err);
        assertEquals(before, Files.readString(output));
    }
}
