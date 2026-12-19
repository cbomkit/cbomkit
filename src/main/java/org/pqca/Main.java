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

import static org.pqca.CliLogger.LOG;

import jakarta.annotation.Nonnull;

import org.pqca.command.EvalCommand;
import org.pqca.command.ScanCommand;

import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.ScopeType;

import java.util.ServiceConfigurationError;

@Command(name = "cbomkit", description = "Create or evaluate a CycloneDX JSON cryptography bill of materials.")
public final class Main {
    @SuppressWarnings("unused") // Picocli handles usage help directly.
    @Option(
            names = {"-h", "--help"},
            usageHelp = true,
            scope = ScopeType.INHERIT,
            description = "Show help for this command.")
    private boolean help;

    private Main() {}

    public static void main(@Nonnull String[] args) {
        CommandLine cli;
        try {
            cli = commandLine();
        } catch (ServiceConfigurationError | CommandLine.InitializationException error) {
            // Startup failed before a configured picocli error writer was available.
            System.err.println("cbomkit: " + error.getMessage());
            System.exit(CommandLine.ExitCode.SOFTWARE);
            return;
        }
        System.exit(cli.execute(args));
    }

    @Nonnull
    static CommandLine commandLine() {
        CommandLine cli = new CommandLine(new Main());
        cli.addSubcommand(ScanCommand.create());
        cli.addSubcommand(new EvalCommand());

        // Resolve the selected command's writer after callers have had a chance to setErr().
        var runLast = cli.getExecutionStrategy();
        cli.setExecutionStrategy(
                parsed -> {
                    var command = parsed.asCommandLineList().getLast();
                    return LOG.withWriter(command.getErr(), () -> runLast.execute(parsed));
                });

        // Keep failures concise. Picocli handles invalid arguments and usage help.
        return cli.setExecutionExceptionHandler(
                (error, command, parsed) -> {
                    command.getErr().println("cbomkit: " + error.getMessage());
                    return CommandLine.ExitCode.SOFTWARE;
                });
    }
}
