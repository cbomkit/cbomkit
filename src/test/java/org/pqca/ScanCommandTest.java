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
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.pqca.CliLogger.LOG;
import static org.pqca.CommandResult.run;
import static org.pqca.CommandResult.scan;
import static org.pqca.ScanReports.JSON;
import static org.pqca.ScanReports.locations;

import jakarta.annotation.Nonnull;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import javax.tools.ToolProvider;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.command.ScanCommand;
import org.pqca.files.ignore.IgnorePatterns;
import org.pqca.fixture.Pkcs7Bundles;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;
import org.pqca.scan.file.ScanCoverage.Reason;
import org.pqca.scan.file.ScanCoverage.Target;
import org.pqca.scan.file.directory.DirectoryScanner;
import org.pqca.scan.file.image.ImageScanner;

class ScanCommandTest {
    private static final Path FILES = Path.of("src/test/resources/fixtures");
    @TempDir Path temp;

    @ParameterizedTest
    @EnumSource(Target.class)
    void directFileScansReturnCoverageWithoutEnforcingCliPolicy(@Nonnull Target target)
            throws Exception {
        // Neither entry will reach a detector.
        Path root = temp.resolve("root");
        ScannerPlugin scanner;
        if (target == Target.DIRECTORY) {
            Files.createDirectory(root);
            Files.createFile(root.resolve("empty"));
            Files.writeString(root.resolve("ignored"), "text");
            scanner = new DirectoryScanner();
        } else {
            OciImages.write(root, Map.of("empty", new byte[0], "ignored", "text".getBytes()));
            scanner = new ImageScanner();
        }

        // Bind a writer to distinguish scanner progress from CLI coverage diagnostics.
        var skipped = new HashMap<String, String>();
        var patterns = IgnorePatterns.of(List.of("ignored"));
        var request = new ScanRequest(root.toString(), patterns, null, skipped::put);
        var log = new StringWriter();
        var metadata =
                LOG.withWriter(new PrintWriter(log), () -> scanner.scan(request, nodes -> fail()));

        // A direct caller receives the counts and can decide whether to publish.
        var coverage = metadata.coverage();
        assertNotNull(coverage);
        assertEquals(target, coverage.target());
        assertEquals(0, coverage.examined());
        assertEquals(1, coverage.ignored());
        assertEquals(Map.of(Reason.EMPTY, 1L), coverage.reasons());
        assertEquals(Map.of("empty", "empty"), skipped);
        assertFalse(log.toString().contains("Skipped "));
        assertFalse(log.toString().contains("No files examined"));
    }

    @Test
    void skippedPathsAreOnlyPrintedForTheInvocationThatRequestedThem() throws Exception {
        // Reuse the same command and writer for a verbose scan and a default scan.
        var err = new StringWriter();
        var cli = Main.commandLine().setErr(new PrintWriter(err));
        Path root = Files.createDirectory(temp.resolve("root"));
        Files.createFile(root.resolve("private.txt"));
        String output = temp.resolve("report.json").toString();
        String error = "[ERROR] No files examined: skipped 1 (1 empty).";

        // The first invocation prints the path once, before the failure.
        assertEquals(
                1, cli.execute("scan", "dir", root.toString(), "-o", output, "--show-skipped"));
        assertEquals(
                List.of("[INFO] Skipped private.txt: empty", error),
                err.toString().lines().toList());

        // The next invocation has fresh counts and only suggests how to see the paths.
        err.getBuffer().setLength(0);
        assertEquals(1, cli.execute("scan", "dir", root.toString(), "-o", output));
        assertEquals(error + " Use --show-skipped for paths.", err.toString().strip());

        // Explicitly disabling the flag must also keep paths private.
        err.getBuffer().setLength(0);
        assertEquals(
                1,
                cli.execute("scan", "dir", root.toString(), "-o", output, "--show-skipped=false"));
        assertEquals(error + " Use --show-skipped for paths.", err.toString().strip());
    }

    @Test
    void hardLinksToReportAndIgnoreFileAreExcluded(@TempDir Path root) throws Exception {
        Path output = Files.writeString(temp.resolve("report.json"), "before");
        Files.createLink(root.resolve("report-alias"), output);
        Files.createLink(
                root.resolve("rules-alias"),
                Files.writeString(root.resolve(".cbomkitignore"), "*.tmp"));
        Path destination = temp.resolve("unused/../report.json");
        var result = run(1, "scan", "dir", root.toString(), "-o", destination.toString());
        assertTrue(result.err().contains("No files examined: ignored 3."), result::err);
        assertEquals("before", Files.readString(output));
    }

    @ParameterizedTest
    @ValueSource(strings = {"dir", "code", "image"})
    void invalidTargetsNameTheProblemAndEscapeThePath(String command) throws Exception {
        String output = temp.resolve("report.json").toString();

        // A bidirectional control is valid in file names on every platform.
        String missing = temp.resolve("missing\u202E").toString();
        String displayed = missing.replace("\\", "\\\\").replace("\u202E", "\\u{202E}");
        var result = run(1, "scan", command, missing, "-o", output);
        assertEquals(
                command.equals("image")
                        ? "[ERROR] OCI layout directory does not exist: " + displayed
                        : "[ERROR] " + displayed + ": not found",
                result.err().strip());

        String file = Files.writeString(temp.resolve("file\u202E"), "text").toString();
        result = run(1, "scan", command, file, "-o", output);
        assertFalse(result.err().contains("\u202E"), result::err);
    }

    @Test
    void linkedIgnoreFileIsAUsageError() throws Exception {
        Path root = Files.createDirectory(temp.resolve("target"));
        Files.createSymbolicLink(root.resolve(".cbomkitignore"), temp.resolve("missing"));
        for (String command : List.of("dir", "code")) {
            var result =
                    run(
                            2,
                            "scan",
                            command,
                            root.toString(),
                            "-o",
                            temp.resolve("report").toString());
            assertTrue(
                    result.err().contains(".cbomkitignore must not be a symbolic link"),
                    result::err);
        }
    }

    @Test
    void failedReportReplacementDoesNotPrintTemporaryName() throws Exception {
        // Force a write failure at a destination whose name needs escaping.
        Path root = Files.createDirectory(temp.resolve("source"));
        Files.writeString(root.resolve("plain"), "hello");
        Path output = Files.createDirectory(temp.resolve("existing\u202E"));
        Files.writeString(output.resolve("child"), "preserved");

        // The CLI should escape the requested path once and omit the temporary name.
        var result = run(1, "scan", "dir", root.toString(), "-o", output.toString());
        assertTrue(
                result.err().contains("existing\\u{202E}: cannot write report (is a directory)"),
                result::err);
        assertFalse(result.err().contains(".cbomkit-"), result::err);
        assertEquals("preserved", Files.readString(output.resolve("child")));
    }

    @Test
    void helpListsOnlyTheOptionsEachScannerAccepts() {
        // Help is available on both parent commands without choosing a scanner.
        var root = run(0, "--help");
        assertTrue(root.out().startsWith("Usage: cbomkit"));
        assertTrue(root.err().isEmpty(), root::err);
        assertTrue(run(0, "scan", "-h").out().startsWith("Usage: cbomkit scan"));

        // Each command shows its own defaults for the shared options.
        for (String scanner : List.of("code", "dir", "image")) {
            String help = run(0, "scan", scanner, "--help").out();
            assertTrue(help.startsWith("Usage: cbomkit scan " + scanner), help);
            assertTrue(help.contains("--spec-version") && help.contains("default: 1.7"), help);
            assertTrue(help.contains("--ignore") && help.contains("--phase"), help);
            String phaseHelp =
                    switch (scanner) {
                        case "code" -> "default: build";
                        case "image" -> "default: post-build";
                        default -> "Omitted by default.";
                    };
            assertTrue(help.contains(phaseHelp), help);

            // Only plugins that register an extra option should advertise it.
            assertEquals(scanner.equals("code"), help.contains("--language"));
            if (scanner.equals("code")) {
                assertTrue(
                        help.contains(
                                "Select a language: "
                                        + String.join(", ", Checkout.bundledLanguages())),
                        help);
            }
            for (String option :
                    List.of(
                            "--confidence",
                            "--ccadb",
                            "--trust-store",
                            "--show-skipped",
                            "--fail-on-partial")) {
                assertEquals(!scanner.equals("code"), help.contains(option), help);
            }
        }
    }

    @Test
    void parentHelpPreservesTheScannerErrorWriter() throws Exception {
        Files.writeString(temp.resolve("plain"), "hello");
        // Install a writer directly on the directory subcommand.
        var cli = Main.commandLine().setOut(new PrintWriter(Writer.nullWriter()));
        var dir = cli.getSubcommands().get("scan").getSubcommands().get("dir");
        var err = new StringWriter();
        dir.setErr(new PrintWriter(err));

        // Displaying parent help must leave that writer available for the next scan.
        assertEquals(0, cli.execute("--help"));
        assertEquals(0, cli.execute("scan", "--help"));

        Path output = temp.resolve("report\u202E.json");
        assertEquals(0, cli.execute("scan", "dir", temp.toString(), "-o", output.toString()));
        assertTrue(Files.isRegularFile(output));
        String displayed = output.toString().replace("\\", "\\\\").replace("\u202E", "\\u{202E}");
        assertEquals(
                List.of("[INFO] Examined 1 file.", "[INFO] Wrote CBOM to " + displayed),
                err.toString().lines().toList());
    }

    @Test
    void progressWarningsAndCompletionUseTheCommandErrorWriter() throws Exception {
        // Use an encrypted store to trigger a warning in both scanners.
        Path root = Files.createDirectory(temp.resolve("files"));
        Path file = root.resolve("store\u202E.p12");
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        var certificate =
                new JcaX509CertificateConverter().getCertificate(Pkcs7Bundles.certificate("root"));
        store.setCertificateEntry("root", certificate);
        try (var stream = Files.newOutputStream(file)) {
            store.store(stream, new char[0]);
        }

        Path image = temp.resolve("layout");
        OciImages.write(image, Map.of(file.getFileName().toString(), Files.readAllBytes(file)));

        // Check the warning and completion messages from the root command.
        Path output = temp.resolve("report.json");
        String warning =
                "[WARN] store\\u{202E}.p12: skipped encrypted PKCS#12 contents. "
                        + "Some certificates may be missing.";
        String completion = "[INFO] Wrote CBOM to " + output.toString().replace("\\", "\\\\");

        var directory = run(0, "scan", "dir", root.toString(), "-o", output.toString());
        assertTrue(directory.out().isEmpty());
        assertEquals(
                List.of(warning, "[INFO] Examined 1 file.", completion),
                directory.err().lines().toList());

        // Exercise the same writer binding without the root command.
        var err = new StringWriter();
        var standalone = ScanCommand.create().setErr(new PrintWriter(err));
        assertEquals(0, standalone.execute("dir", root.toString(), "-o", output.toString()));
        assertEquals(
                List.of(warning, "[INFO] Examined 1 file.", completion),
                err.toString().lines().toList());

        // The image scanner also sends layer progress to the error writer.
        var result = run(0, "scan", "image", image.toString(), "-o", output.toString());
        assertTrue(result.out().isEmpty());
        assertEquals(
                List.of(
                        "[INFO] Reading 1 image layer...",
                        "[INFO] Scanning files in the final image filesystem...",
                        warning,
                        "[INFO] Examined 1 file.",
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
        // Repeat a bundled language in a CycloneDX 1.6 scan.
        var selected = Checkout.bundledLanguages().stream().limit(2).toList();
        var report =
                scan(
                        "code",
                        Checkout.ROOT,
                        temp.resolve("code.json"),
                        "--spec-version",
                        "1.6",
                        "--language",
                        selected.getFirst(),
                        "--language",
                        selected.getLast(),
                        "--language",
                        selected.getFirst());

        // Each selected language should contribute its evidence only once.
        Checkout.assertFindings(report, selected);
        assertEquals("1.6", report.get("specVersion").asText());
        assertTrue(report.findValues("algorithmFamily").isEmpty());
    }

    @Test
    void invalidLanguageSelectionsPreserveThePreviousReport() throws Exception {
        // Include unavailable analyzers as well as invalid language names.
        Path output = Files.writeString(temp.resolve("report.json"), "previous");
        var bundled = Checkout.bundledLanguages();
        var invalidNames =
                new ArrayList<>(List.of("java", "python", "csharp", "go", "cpp", "ruby", ""));
        invalidNames.removeAll(bundled);

        // Run each invalid selection against an existing report.
        for (String invalid : invalidNames) {
            var result =
                    run(
                            2,
                            "scan",
                            "code",
                            Checkout.ROOT.toString(),
                            "--language",
                            bundled.getFirst(),
                            "--language",
                            invalid,
                            "-o",
                            output.toString());

            assertTrue(
                    result.err().contains("Bundled languages: " + String.join(", ", bundled)),
                    result::err);
            assertEquals("previous", Files.readString(output));
        }
    }

    @Test
    void unsupportedOptionsAndInvalidValuesAreUsageErrors() throws Exception {
        // Plugin-specific options cannot be used with other scanners.
        Path output = Files.writeString(temp.resolve("report.json"), "previous");
        assertUsageError(output, "dir", "--language", "java", "--language");
        assertUsageError(output, "image", "--language", "java", "--language");
        assertUsageError(output, "code", "--confidence", "high", "--confidence");

        // All scanners share lifecycle validation, including those with a default phase.
        for (String scanner : List.of("code", "dir", "image")) {
            assertUsageError(
                    output,
                    scanner,
                    "--phase",
                    "unknown",
                    "Unknown CycloneDX lifecycle phase 'unknown'");
        }

        // Invalid arguments must leave the previous report intact.
        assertUsageError(output, "dir", "--spec-version", "1.5", "1.6 or 1.7");
        assertUsageError(output, "dir", "--confidence", "certain", "low, medium or high");
        assertUsageError(output, "dir", "--trust-store", "../roots", "--trust-store");
        assertUsageError(
                output, "dir", "--ignore", "[a", "Invalid ignore pattern '[a' in --ignore");

        run(2, "scan", "dir", temp.toString());
        run(2, "scan", "dir", "-o", output.toString());
        run(2, "scan", "bad-command");
        assertEquals("previous", Files.readString(output));
    }

    private void assertUsageError(
            Path output, String scanner, String option, String value, String message) {
        var result =
                run(2, "scan", scanner, temp.toString(), option, value, "-o", output.toString());
        assertTrue(result.out().isEmpty());
        assertTrue(result.err().contains(message), result::err);
    }

    @Test
    void usageErrorsEscapeInputAndKeepPicocliHelpAndSuggestions() {
        // ScanCommand reports malformed patterns after argument parsing.
        String output = temp.resolve("report.json").toString();
        var invalid = run(2, "scan", "dir", temp.toString(), "-o", output, "--ignore", "[a\u202E");
        assertTrue(invalid.out().isEmpty());
        assertTrue(
                invalid.err()
                        .startsWith("[ERROR] Invalid ignore pattern '[a\\u{202E}' in --ignore"),
                invalid::err);
        assertTrue(invalid.err().contains("Usage: cbomkit scan dir"), invalid::err);

        // Picocli itself reports unknown options and suggests matching names.
        var typo = run(2, "scan", "dir", temp.toString(), "-o", output, "--outpt\u202E");
        assertTrue(typo.out().isEmpty());
        assertTrue(typo.err().contains("--outpt\\u{202E}"), typo::err);
        assertTrue(typo.err().contains("Possible solutions: --output"), typo::err);
        assertFalse(typo.err().contains("Usage:"), typo::err);
    }

    @Test
    void explicitPhaseOverridesOnlyTheCurrentScan() throws Exception {
        // Reuse a single command tree to catch state leaking between parses.
        var cli = Main.commandLine().setErr(new PrintWriter(Writer.nullWriter()));
        Path root = Files.createDirectory(temp.resolve("root"));
        Path image = temp.resolve("image");
        Files.writeString(root.resolve("file.txt"), "hello");
        OciImages.write(image, Map.of("file.txt", "hello".getBytes()));
        Path output = temp.resolve("report.json");

        for (String scanner : List.of("code", "image", "dir")) {
            // Override a plugin default and a root default in the same scan.
            String target = (scanner.equals("image") ? image : root).toString();
            assertEquals(
                    0,
                    cli.execute(
                            "scan",
                            scanner,
                            target,
                            "-o",
                            output.toString(),
                            "--phase",
                            "discovery",
                            "--spec-version",
                            "1.6"));

            var explicit = JSON.readTree(output.toFile());
            assertEquals("discovery", explicit.at("/metadata/lifecycles/0/phase").asText());
            assertEquals("1.6", explicit.path("specVersion").asText());

            // Without explicit values, both defaults should be restored.
            assertEquals(0, cli.execute("scan", scanner, target, "-o", output.toString()));
            var defaults = JSON.readTree(output.toFile());
            assertEquals("1.7", defaults.path("specVersion").asText());
            if (scanner.equals("dir")) {
                assertFalse(defaults.path("metadata").has("lifecycles"));
            } else {
                assertEquals(
                        scanner.equals("code") ? "build" : "post-build",
                        defaults.at("/metadata/lifecycles/0/phase").asText());
            }
        }
    }

    @Test
    void directoryPhaseAndFieldsFollowTheRequestedSchema() throws Exception {
        // Check a lifecycle override using the default schema.
        var built = scan("dir", FILES, temp.resolve("built.json"), "--phase", "post-build");
        assertEquals("post-build", built.at("/metadata/lifecycles/0/phase").asText());

        // Request the older schema with a different lifecycle phase.
        Path output = temp.resolve("deployed.json");
        run(
                0,
                "scan",
                "dir",
                "--phase",
                "operations",
                "--spec-version",
                "1.6",
                "--output",
                output.toString(),
                FILES.toString());

        // Check the requested phase and the absence of newer schema fields.
        var deployed = JSON.readTree(output.toFile());
        assertEquals("1.6", deployed.path("specVersion").asText());
        assertEquals("operations", deployed.at("/metadata/lifecycles/0/phase").asText());
        assertEquals(locations(built), locations(deployed));
        assertTrue(deployed.findValuesAsText("curve").contains("secp256r1"));
        assertFalse(deployed.findValues("algorithmRef").isEmpty());

        for (String field :
                List.of("algorithmFamily", "ellipticCurve", "relatedCryptographicAssets")) {
            assertTrue(deployed.findValues(field).isEmpty(), field);
        }
    }

    @Test
    void confidenceDefaultsToMediumAndFiltersBeforeOverlappingMatches() throws Exception {
        // Use a value that can match both a generic password and an API key rule.
        Path root = Files.createDirectory(temp.resolve("app"));
        String value = "q7Xk2Lm9Rt" + "4Vb8Nz3Wc6";
        Files.writeString(root.resolve("app.conf"), "my_token.auth_password = \"" + value + "\"\n");
        Path output = temp.resolve("report.json");

        // The default threshold excludes the low-confidence password match.
        var defaults = scan("dir", root, output);
        assertFalse(defaults.toString().contains(value));
        assertEquals(
                List.of("credential@generic-api-key"),
                defaults.path("components").findValuesAsText("name"));

        // Lowering the threshold lets the more specific rule take precedence.
        var low = scan("dir", root, output, "--confidence", "low");
        assertEquals(
                List.of("credential@generic-password"),
                low.path("components").findValuesAsText("name"));

        assertTrue(scan("dir", root, output, "--confidence", "high").path("components").isEmpty());
    }

    @Test
    void ignoredSourcesNeverReachTheAnalyzers() throws Exception {
        // Combine a checkout exclusion with command-line patterns.
        var checkout = Checkout.copy(temp.resolve("checkout"));
        Files.writeString(checkout.resolve(".cbomkitignore"), "python/\ngo/\n");

        var code =
                scan(
                        "code",
                        checkout,
                        temp.resolve("code.json"),
                        "--ignore",
                        "second/",
                        "--ignore",
                        "dotnet/",
                        "--ignore",
                        "cpp/include/",
                        "--ignore",
                        "*.cpp");

        // Derive the remaining source locations from the bundled analyzers.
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
    void ignoringAJavaArchiveExcludesItFromTypeResolution() throws Exception {
        assumeTrue(Checkout.bundledLanguages().contains("java"));

        // Compile the dependency outside the checkout so only the JAR can supply the digest name.
        Path names =
                Files.writeString(
                        temp.resolve("Names.java"),
                        """
                        package example;
                        public class Names { public static final String DIGEST = "SHA-512"; }
                        """);
        var compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler);
        assertEquals(
                0,
                compiler.run(
                        null, null, null, "-proc:none", "-d", temp.toString(), names.toString()));

        // Place the JAR at the checkout root and the test source in a nested Maven module.
        Path root = Files.createDirectory(temp.resolve("checkout"));
        try (var jar = new JarOutputStream(Files.newOutputStream(root.resolve("names.jar")))) {
            jar.putNextEntry(new JarEntry("example/Names.class"));
            Files.copy(temp.resolve("example/Names.class"), jar);
        }
        Path module = Files.createDirectory(root.resolve("app"));
        Files.createFile(module.resolve("pom.xml"));
        Path tests = Files.createDirectories(module.resolve("src/test"));
        Files.writeString(
                tests.resolve("Hash.java"),
                """
                import java.security.MessageDigest;
                class Hash {
                    void test() throws Exception {
                        MessageDigest.getInstance("SHA-256");
                        MessageDigest.getInstance(example.Names.DIGEST);
                    }
                }
                """);

        // Only the call site contributes evidence. The literal stays detectable without the JAR.
        Path output = temp.resolve("code.json");
        var included = scan("code", root, output);
        assertTrue(included.path("components").findValuesAsText("name").contains("SHA-512"));
        assertEquals(List.of("app/src/test/Hash.java"), locations(included));
        var excluded = scan("code", root, output, "--ignore", "*.jar");
        assertEquals(List.of("SHA-256"), excluded.path("components").findValuesAsText("name"));
    }

    @Test
    void directoryScanCombinesIgnoreOptionsAndSkipsTheIgnoreFileItself() throws Exception {
        // Put detectable material in both the ignore file and the files it excludes.
        Path root = Files.createDirectory(temp.resolve("files"));
        String pem = Files.readString(FILES.resolve("ec-certificate.pem"));
        Files.writeString(root.resolve(".cbomkitignore"), "ignored.pem\n" + pem);
        for (String file : List.of("ignored.pem", "local.key", "kept.pem")) {
            Files.writeString(root.resolve(file), pem);
        }

        // Check the combined exclusions against the surviving paths.
        assertEquals(
                List.of("kept.pem"),
                locations(scan("dir", root, temp.resolve("dir.json"), "--ignore", "*.key")));
    }

    @Test
    void movingTheReportKeepsSourceLocationsRelativeToTheCheckout() throws Exception {
        // Scan the same modules with the report inside and outside the checkout.
        Path checkout = Checkout.copy(temp.resolve("checkout"));
        var inside = scan("code", checkout, checkout.resolve("reports/code.json"));
        var outside = scan("code", checkout, temp.resolve("code.json"));

        // The expected evidence includes module names and line numbers.
        Checkout.assertFindings(inside, Checkout.bundledLanguages());
        Checkout.assertFindings(outside, Checkout.bundledLanguages());
        assertEquals(locations(inside), locations(outside));
    }

    @Test
    void localExclusionsMatchOnlyTheExactFileInsideTheScanRoot() throws Exception {
        // The output name contains glob syntax and also occurs in another directory.
        Path root = Files.createDirectory(temp.resolve("files"));
        Path nested = Files.createDirectory(root.resolve("nested"));
        String pem = Files.readString(FILES.resolve("ec-certificate.pem"));
        Path output = Files.writeString(root.resolve("report[1].pem"), pem);
        Files.writeString(root.resolve("report1.pem"), pem);
        Files.writeString(nested.resolve("report[1].pem"), pem);

        // Only the file being replaced is excluded from the scan.
        var report = scan("dir", root, output);
        assertEquals(List.of("nested/report[1].pem", "report1.pem"), locations(report));
    }

    @Test
    void localFileExclusionsDoNotHideFilesInAnImage() throws Exception {
        // Give a file inside the image the same name as the report in the local layout.
        Path layout = temp.resolve("image");
        byte[] certificate = Files.readAllBytes(FILES.resolve("ec-certificate.pem"));
        OciImages.write(layout, Map.of("report.pem", certificate, "ignored.pem", certificate));

        // Only the explicit ignore pattern applies to the image's filesystem.
        var report = scan("image", layout, layout.resolve("report.pem"), "--ignore", "ignored.pem");
        assertEquals(List.of("report.pem"), locations(report));
    }

    @Test
    void emptyScansExcludeTheOutputAndFailuresPreserveIt() throws Exception {
        // Use an output inside the target and give it content the detector would recognize.
        Path root = Files.createDirectory(temp.resolve("empty"));
        Path output = root.resolve("report.json");
        assertTrue(scan("code", root, output).path("components").isEmpty());

        Files.writeString(output, Files.readString(FILES.resolve("ec-certificate.pem")));
        assertTrue(
                run(1, "scan", "dir", root.toString(), "-o", output.toString())
                        .err()
                        .contains("No files examined: ignored 1."));
        assertEquals(
                Files.readString(FILES.resolve("ec-certificate.pem")), Files.readString(output));

        // Both a usage error and a missing target must leave the previous report intact.
        String before = Files.readString(output);
        Files.writeString(root.resolve(".cbomkitignore"), "ok/\nsrc/{a,b\n");
        var result = run(2, "scan", "dir", root.toString(), "-o", output.toString());
        assertTrue(result.err().contains("in .cbomkitignore"), result::err);

        var failure =
                run(1, "scan", "dir", temp.resolve("missing").toString(), "-o", output.toString());
        assertTrue(failure.out().isEmpty());
        assertTrue(failure.err().startsWith("[ERROR] "), failure::err);
        assertFalse(failure.err().contains("Wrote CBOM"), failure::err);
        assertEquals(before, Files.readString(output));
    }
}
