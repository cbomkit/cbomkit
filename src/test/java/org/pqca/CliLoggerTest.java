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
import static org.pqca.CliLogger.LOG;

import org.junit.jupiter.api.Test;

import picocli.CommandLine;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

class CliLoggerTest {
    @Test
    void concurrentCommandsUseTheirOwnWriters() throws Exception {
        var ready = new CyclicBarrier(2);
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var first = executor.submit(() -> execute("first", ready));
            var second = executor.submit(() -> execute("second", ready));
            assertEquals(List.of("first", "cbomkit: warning: first"), first.get());
            assertEquals(List.of("second", "cbomkit: warning: second"), second.get());
        }
    }

    private static List<String> execute(String name, CyclicBarrier ready) {
        var err = new StringWriter();
        var cli = Main.commandLine();
        var probe = new CommandLine(new Probe(name, ready));
        cli.addSubcommand("probe", probe);
        probe.setErr(new PrintWriter(err));
        assertEquals(0, cli.execute("probe"), err::toString);
        LOG.info("outside the command");
        return err.toString().lines().toList();
    }

    @CommandLine.Command
    private record Probe(String name, CyclicBarrier ready) implements Callable<Integer> {
        @Override
        public Integer call() throws Exception {
            ready.await(10, TimeUnit.SECONDS);
            LOG.info("{}", name);
            // A nested execution failure must restore the outer command's writer.
            CommandResult.run(1, "eval", "missing.json", "--policy", "missing.yaml");
            LOG.warn("{}", name);
            return 0;
        }
    }
}
