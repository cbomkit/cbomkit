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
package org.pqca.command;

import static org.junit.jupiter.api.Assertions.*;

import com.ibm.mapper.model.INode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import org.cyclonedx.exception.GeneratorException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pqca.CliLogger;
import org.pqca.scan.ScanMetadata;
import org.pqca.scan.ScanRequest;
import org.pqca.scan.ScannerPlugin;

class ScanCommandReportTest {
    @TempDir Path temp;

    @Test
    void reportDestinationCannotBeADirectory() throws Exception {
        Path output = Files.createDirectory(temp.resolve("reports"));
        Files.writeString(output.resolve("keep"), "text");
        assertEquals(
                CliLogger.escape(output.toString()) + ": cannot write report (is a directory)",
                failure(output));
        assertTrue(Files.exists(output.resolve("keep")));
    }

    @Test
    void storageErrorsAreFoundInsideGeneratorExceptions() {
        var full = new IOException("/private/path: No space left on device");
        assertEquals(
                "report.json: cannot write report (disk full)",
                ScanCommand.reportError(
                        Path.of("report.json"), new GeneratorException("private data", full)));
        assertEquals(
                "report.json: cannot write report",
                ScanCommand.reportError(
                        Path.of("report.json"), new GeneratorException("private data")));
    }

    private static String failure(Path output) {
        var command =
                ScanCommand.create(
                        new ScannerPlugin() {
                            @Override
                            public String commandName() {
                                return "test";
                            }

                            @Override
                            public String description() {
                                return "Test scanner.";
                            }

                            @Override
                            public String targetPlaceholder() {
                                return "TARGET";
                            }

                            @Override
                            public ScanMetadata scan(
                                    ScanRequest request, Consumer<List<INode>> findings) {
                                return ScanMetadata.EMPTY;
                            }
                        });
        var error = new AtomicReference<Exception>();
        command.setExecutionExceptionHandler((thrown, line, parsed) -> {
            error.set(thrown);
            return 1;
        });
        assertEquals(1, command.execute("target", "-o", output.toString()));
        return error.get().getMessage();
    }
}
