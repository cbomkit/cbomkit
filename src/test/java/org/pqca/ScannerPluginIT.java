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

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Map;
import java.util.Objects;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.fixture.ExampleScanner;
import org.pqca.scan.ScannerPlugin;

class ScannerPluginIT {
    @Nonnull @TempDir Path temp;

    @Test
    void externalScannerAppearsInHelpAndWritesAReport() throws Exception {
        // Install the provider in an isolated copy of the distribution.
        Path dist = PackagedCli.CLI.getParent();
        Path launcher =
                Files.copy(
                        PackagedCli.CLI,
                        temp.resolve("cbomkit"),
                        StandardCopyOption.COPY_ATTRIBUTES);
        Files.copy(dist.resolve("cbomkit.jar"), temp.resolve("cbomkit.jar"));
        Path lib = Files.createDirectory(temp.resolve("lib"));
        try (var jars = Files.newDirectoryStream(dist.resolve("lib"), "*.jar")) {
            for (Path jar : jars) {
                Files.copy(jar, lib.resolve(jar.getFileName()));
            }
        }

        writePluginJar(lib.resolve("example-scanner.jar"));

        // Check discovery and the positional argument label supplied by the provider.
        var help = PackagedCli.runLauncher(launcher, temp, Map.of(), "scan", "example", "--help");
        assertTrue(help.contains("Scan an example target."));
        assertTrue(help.contains("EXAMPLE"));
        assertTrue(help.contains("--prefix") && help.contains("default: 1.6"), help);
        assertTrue(help.contains("reports/example.json") && help.contains("*.bak"), help);

        // The external scanner's option and defaults stay local to its command.
        var dir = PackagedCli.runLauncher(launcher, temp, Map.of(), "scan", "dir", "--help");
        assertFalse(dir.contains("--prefix"), dir);
        assertTrue(dir.contains("default: 1.7"), dir);

        // Omit every option to exercise all four shared defaults set by the scanner.
        PackagedCli.runLauncher(launcher, temp, Map.of(), "scan", "example", "sample.bak");
        var defaults =
                PackagedCli.readReport(temp.resolve("reports/example.json"), Version.VERSION_16);
        assertEquals("discovery", defaults.at("/metadata/lifecycles/0/phase").asText());
        assertTrue(defaults.path("components").isEmpty());
        assertTrue(defaults.at("/metadata/properties").isEmpty());
        assertEquals(1, defaults.at("/metadata/tools/services").size());

        // Explicit exclusions replace the plugin default, so sample.bak is now included.
        PackagedCli.runLauncher(
                launcher,
                temp,
                Map.of(),
                "scan",
                "example",
                "sample.bak",
                "--spec-version",
                "1.7",
                "--phase",
                "pre-build",
                "--ignore",
                "*.tmp",
                "--prefix",
                "custom:",
                "-o",
                "custom.json");

        var report = PackagedCli.readReport(temp.resolve("custom.json"), Version.VERSION_17);
        assertEquals("pre-build", report.at("/metadata/lifecycles/0/phase").asText());
        assertEquals("credential@custom:token", report.at("/components/0/name").asText());
        assertEquals("sample.bak", ScanReports.location(report.at("/components/0")));
        assertEquals("example:rulesVersion", report.at("/metadata/properties/0/name").asText());
        assertEquals("1", report.at("/metadata/properties/0/value").asText());

        // The CLI lists the analyzer supplied by the plugin after CBOMkit.
        var tools = report.at("/metadata/tools/services");
        assertEquals(2, tools.size());
        assertEquals("Example Scanner", tools.at("/1/name").asText());
        assertEquals("Example", tools.at("/1/provider/name").asText());
        assertEquals("2.0", tools.at("/1/version").asText());
    }

    private static void writePluginJar(@Nonnull Path path) throws IOException {
        try (var jar = new JarOutputStream(Files.newOutputStream(path))) {
            // Package just the plugin class and its Java service provider entry.
            String provider = ExampleScanner.class.getName();
            String classFile = provider.replace('.', '/') + ".class";
            jar.putNextEntry(new JarEntry(classFile));
            try (var bytes =
                    Objects.requireNonNull(
                            ExampleScanner.class.getResourceAsStream("/" + classFile))) {
                bytes.transferTo(jar);
            }
            jar.putNextEntry(new JarEntry("META-INF/services/" + ScannerPlugin.class.getName()));
            jar.write((provider + "\n").getBytes(StandardCharsets.UTF_8));
        }
    }
}
