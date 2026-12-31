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

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;

/** Run the assembled launcher outside the source tree with an isolated action environment. */
final class PackagedCli {
    static final Path FILE_FIXTURES = Path.of("target/theia-fixtures").toAbsolutePath();
    static final Path CLI = Path.of("target/cbomkit-dist/cbomkit/cbomkit").toAbsolutePath();

    private PackagedCli() {}

    static String run(Path cwd, Map<String, String> env, String... args) throws Exception {
        return runLauncher(CLI, cwd, env, args);
    }

    static String fail(Path cwd, Map<String, String> env, String... args) throws Exception {
        return runLauncher(1, CLI, cwd, env, args);
    }

    static String runLauncher(Path launcher, Path cwd, Map<String, String> env, String... args)
            throws Exception {
        return runLauncher(0, launcher, cwd, env, args);
    }

    private static String runLauncher(
            int expectedExit, Path launcher, Path cwd, Map<String, String> env, String... args)
            throws Exception {
        // Capture both process streams in the test's working directory.
        var command = new ArrayList<>(List.of(launcher.toString()));
        command.addAll(List.of(args));
        Path log = cwd.resolve("cli.log");
        var builder =
                new ProcessBuilder(command)
                        .directory(cwd.toFile())
                        .redirectErrorStream(true)
                        .redirectOutput(log.toFile());

        // Isolate workflow and locale settings from the machine running the tests.
        builder.environment()
                .keySet()
                .removeIf(k -> k.startsWith("GITHUB_") || k.startsWith("LC_") || k.equals("LANG"));
        builder.environment().put("JAVA_HOME", System.getProperty("java.home"));
        builder.environment().putAll(env);

        // Stop a stalled launcher before reading its diagnostics.
        Process process = builder.start();
        if (!process.waitFor(90, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("Packaged CLI timed out");
        }

        String output = Files.readString(log);
        assertEquals(expectedExit, process.exitValue(), output);
        return output;
    }

    static JsonNode readReport(Path output, Version expected) throws Exception {
        // Check the requested schema independently of the version the report claims.
        var errors = new JsonParser().validate(output.toFile(), expected);
        assertTrue(errors.isEmpty(), errors::toString);

        // Check the version declared by the report as well as schema conformance.
        JsonNode report = ScanReports.JSON.readTree(output.toFile());
        assertEquals(expected.getVersionString(), report.path("specVersion").asText());
        assertTrue(report.path("serialNumber").asText().startsWith("urn:uuid:"));
        assertEquals("CBOMkit", report.at("/metadata/tools/services/0/name").asText());

        return report;
    }

    static Map<String, String> action(Path workspace) {
        return Map.of(
                "GITHUB_SERVER_URL", "https://git.example.org/",
                "GITHUB_REPOSITORY", "team/project",
                "GITHUB_REF_NAME", "v1.2.3",
                "GITHUB_SHA", "a".repeat(40),
                "GITHUB_WORKSPACE", workspace.toString());
    }
}
