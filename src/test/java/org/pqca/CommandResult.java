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

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

record CommandResult(String out, String err) {
    static JsonNode scan(String scanner, Path root, Path output, String... options)
            throws Exception {
        // Run the scanner with the same arguments a user would pass to the CLI.
        var args =
                new ArrayList<>(List.of("scan", scanner, root.toString(), "-o", output.toString()));
        args.addAll(List.of(options));
        run(0, args.toArray(String[]::new));

        // Check the saved report before returning it to the test.
        var report = ScanReports.JSON.readTree(output.toFile());
        ScanReports.assertReferences(report);
        return report;
    }

    static CommandResult run(int expectedExit, String... args) {
        // Capture both command streams without changing the JVM's global writers.
        var out = new StringWriter();
        var err = new StringWriter();
        int exit =
                Main.commandLine()
                        .setOut(new PrintWriter(out, true))
                        .setErr(new PrintWriter(err, true))
                        .execute(args);

        // Include the diagnostics if the command exits unexpectedly.
        assertEquals(expectedExit, exit, err::toString);
        return new CommandResult(out.toString(), err.toString());
    }
}
