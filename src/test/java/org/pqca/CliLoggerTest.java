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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.pqca.CliLogger.LOG;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class CliLoggerTest {
    @Test
    void diagnosticsEscapeControlsAndWorkflowCommandsOnceAfterFormatting() throws Exception {
        // A workflow command can span two arguments or start in the message template.
        var err = new StringWriter();
        LOG.withWriter(
                new PrintWriter(err),
                () -> {
                    LOG.info("{}{}", "a\\b\n\u0085\u202E\u2028\u2029#", "#[x]");
                    LOG.warn("#{} {}", "#vso[y]", "café💡\uDB40\uDC01");
                    return null;
                });

        // Progress, warnings and command errors each occupy one line.
        assertEquals(
                List.of(
                        "[INFO] a\\\\b\\u{000A}\\u{0085}\\u{202E}\\u{2028}\\u{2029}\\u{0023}#[x]",
                        "[WARN] \\u{0023}#vso[y] café💡\\u{E0001}"),
                err.toString().lines().toList());

        // Detector failures retain their original cause, which can contain scanned data.
        var error = new IOException("bad\nname: detection failed", new IOException("private data"));
        assertEquals("[ERROR] bad\\u{000A}name: detection failed", CliLogger.errorMessage(error));
    }

    @Test
    void concurrentCommandsUseTheirOwnWriters() throws Exception {
        // Hold both commands at the barrier until each has bound its own writer.
        var ready = new CyclicBarrier(2);
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var first = executor.submit(() -> execute("first", ready));
            var second = executor.submit(() -> execute("second", ready));

            // Each command should see only its own messages.
            assertEquals(List.of("[INFO] first", "[WARN] first"), first.get());
            assertEquals(List.of("[INFO] second", "[WARN] second"), second.get());
        }
    }

    private static List<String> execute(String name, CyclicBarrier ready) throws Exception {
        var err = new StringWriter();
        LOG.withWriter(
                new PrintWriter(err),
                () -> {
                    ready.await(10, TimeUnit.SECONDS);
                    LOG.info("{}", name);
                    LOG.warn("{}", name);
                    return null;
                });

        return err.toString().lines().toList();
    }

    @Test
    void nestedFailureRestoresTheEnclosingWriter() throws Exception {
        // Bind separate writers to the outer command and the failing nested call.
        var outer = new StringWriter();
        var inner = new StringWriter();
        LOG.withWriter(
                new PrintWriter(outer),
                () -> {
                    assertThrows(
                            IOException.class,
                            () ->
                                    LOG.withWriter(
                                            new PrintWriter(inner),
                                            () -> {
                                                LOG.info("inner");
                                                throw new IOException("scan failed");
                                            }));
                    LOG.info("resumed");
                    return null;
                });

        // Check which writer received the messages after the nested failure.
        assertEquals(List.of("[INFO] inner"), inner.toString().lines().toList());
        assertEquals(List.of("[INFO] resumed"), outer.toString().lines().toList());
    }

    @Test
    void onlyTheCallingThreadLogsDuringTheScan() throws Exception {
        // Log from the command and a worker while the binding is active.
        var err = new StringWriter();
        LOG.withWriter(
                new PrintWriter(err),
                () -> {
                    Thread.startVirtualThread(() -> LOG.info("worker")).join();
                    LOG.info("scan");
                    return null;
                });

        // Check that the binding also ends when the command returns.
        LOG.info("after");
        assertEquals(List.of("[INFO] scan"), err.toString().lines().toList());
    }
}
