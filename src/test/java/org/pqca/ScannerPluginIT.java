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

import org.pqca.fixture.ExampleScanner;
import org.pqca.scan.ScannerPlugin;
import org.cyclonedx.Version;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Map;
import java.util.Objects;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

class ScannerPluginIT {
    @Nonnull @TempDir Path temp;

    @Test
    void externalScannerAppearsInHelpAndWritesAReport() throws Exception {
        // Install the provider in an isolated copy of the distribution.
        Path dist = PackagedCliIT.CLI.getParent();
        Path launcher =
                Files.copy(
                        PackagedCliIT.CLI,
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
        Path log = temp.resolve("cli.log");
        assertEquals(0, PackagedCliIT.invokeLauncher(launcher, temp, Map.of(), "scan", "--help"));
        assertTrue(Files.readString(log).contains("Scan an example target."));
        assertEquals(
                0,
                PackagedCliIT.invokeLauncher(
                        launcher, temp, Map.of(), "scan", "example", "--help"));
        assertTrue(Files.readString(log).contains("EXAMPLE"));

        // Exercise the same argument parsing and CycloneDX writer as the bundled scanners.
        String target = "example.org/sample:1.0";
        assertEquals(
                0,
                PackagedCliIT.invokeLauncher(
                        launcher,
                        temp,
                        Map.of(),
                        "scan",
                        "example",
                        target,
                        "--spec-version",
                        "1.6",
                        "-o",
                        "reports/example.json"),
                () -> PackagedCliIT.log(temp));
        Path output = temp.resolve("reports/example.json");
        var report = PackagedCliIT.readReport(output, Version.VERSION_16);
        assertEquals(target, report.at("/components/0/name").asText());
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
