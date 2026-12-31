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

import jakarta.annotation.Nonnull;
import java.util.ServiceConfigurationError;
import org.pqca.command.EvalCommand;
import org.pqca.command.ScanCommand;
import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.OptionSpec;
import picocli.CommandLine.ScopeType;
import picocli.CommandLine.UnmatchedArgumentException;

public final class Main {
    private Main() {}

    public static void main(@Nonnull String[] args) {
        // Load the command providers before handing any arguments to picocli.
        CommandLine cli;
        try {
            cli = commandLine();
        } catch (ServiceConfigurationError | CommandLine.InitializationException error) {
            // Startup failed before a configured picocli error writer was available.
            System.err.println(CliLogger.errorMessage(error));
            System.exit(CommandLine.ExitCode.SOFTWARE);
            return;
        }

        System.exit(cli.execute(args));
    }

    @Nonnull
    static CommandLine commandLine() {
        // Share the help option with every subcommand.
        var spec = CommandSpec.create().name("cbomkit");
        spec.usageMessage()
                .description("Create or evaluate a CycloneDX JSON cryptography bill of materials.");
        spec.addOption(
                OptionSpec.builder("-h", "--help")
                        .usageHelp(true)
                        .scopeType(ScopeType.INHERIT)
                        .description("Show help for this command.")
                        .build());

        // Route both usage and execution errors through the failing command's writer.
        return new CommandLine(spec)
                .addSubcommand(ScanCommand.create())
                .addSubcommand(EvalCommand.create())
                .setParameterExceptionHandler((error, args) -> {
                    // The diagnostic can contain user input, including invalid option values.
                    var command = error.getCommandLine();
                    var err = command.getErr();
                    err.println(CliLogger.errorMessage(error));

                    // Let Picocli suggest corrections or show the command's usage.
                    if (!UnmatchedArgumentException.printSuggestions(error, err)) {
                        command.usage(err);
                    }
                    return command.getCommandSpec().exitCodeOnInvalidInput();
                })
                .setExecutionExceptionHandler((error, command, parsed) -> {
                    command.getErr().println(CliLogger.errorMessage(error));
                    return CommandLine.ExitCode.SOFTWARE;
                });
    }
}
